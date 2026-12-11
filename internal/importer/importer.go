// Package importer brings existing SSH material into a vault: private key
// files, ssh_config host blocks and the legacy ~/.config/ssh-envs layout.
package importer

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/hatsuraide/sshvault/internal/sshconfig"
	"github.com/hatsuraide/sshvault/internal/vault"
)

// Report collects what an import did; nothing in it is secret.
type Report struct{ Added, Updated, Skipped []string }

func (r *Report) add(s string)  { r.Added = append(r.Added, s) }
func (r *Report) skip(s string) { r.Skipped = append(r.Skipped, s) }

func expand(p string) string {
	if strings.HasPrefix(p, "~/") {
		h, _ := os.UserHomeDir()
		return filepath.Join(h, p[2:])
	}
	return p
}

func stem(path string) string {
	b := filepath.Base(path)
	return strings.TrimSuffix(b, filepath.Ext(b))
}

// Keys imports private key files (or every key file in the given directories).
func Keys(doc *vault.Document, paths []string, passphrase string) *Report {
	r := &Report{}
	var files []string
	for _, p := range paths {
		p = expand(p)
		st, err := os.Stat(p)
		if err != nil {
			r.skip(p + ": " + err.Error())
			continue
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		ents, _ := os.ReadDir(p)
		for _, e := range ents {
			n := e.Name()
			if !e.Type().IsRegular() || strings.HasSuffix(n, ".pub") || n == "known_hosts" || n == "authorized_keys" || n == "config" {
				continue
			}
			files = append(files, filepath.Join(p, n))
		}
	}
	for _, f := range files {
		if _, err := importKeyFile(doc, f, passphrase); err != nil {
			r.skip(fmt.Sprintf("%s: %v", f, err))
		} else {
			r.add("key " + stem(f))
		}
	}
	return r
}

// readSmallFile reads a regular file of at most max bytes. It never opens
// FIFOs, devices or huge files (an IdentityFile pointing at /dev/zero or a
// FIFO must not hang or exhaust memory).
func readSmallFile(path string, max int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("file too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

func importKeyFile(doc *vault.Document, f, passphrase string) (*vault.Entry, error) {
	raw, err := readSmallFile(f, 64*1024)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(string(raw), "PRIVATE KEY") {
		return nil, fmt.Errorf("not a private key")
	}
	name := stem(f)
	// If the vault already knows this key's public half under another name, reuse it.
	if pub, err := vault.PublicFromPrivate(raw, passphrase); err == nil {
		if e := doc.FindCredentialByPublic(pub); e != nil {
			name = e.Name
		}
	}
	return doc.UpsertKey(name, raw, passphrase, false)
}

// Block is one parsed ssh_config Host block.
type Block struct {
	Patterns                                      []string
	HostName, User, Port, IdentityFile, ProxyJump string
}

// ParseSSHConfig parses Host blocks (Include/Match are ignored).
func ParseSSHConfig(path string) ([]Block, error) {
	data, err := readSmallFile(path, 4<<20)
	if err != nil {
		return nil, err
	}
	var out []Block
	var cur *Block
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			key, val, ok = strings.Cut(line, "=")
		}
		if !ok {
			continue
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(val), "=")), `"`)
		switch key {
		case "host":
			out = append(out, Block{Patterns: strings.Fields(val)})
			cur = &out[len(out)-1]
		case "match":
			cur = nil
		case "hostname", "user", "port", "identityfile", "proxyjump":
			if cur == nil {
				continue
			}
			switch key {
			case "hostname":
				cur.HostName = val
			case "user":
				cur.User = val
			case "port":
				cur.Port = val
			case "identityfile":
				if cur.IdentityFile == "" {
					cur.IdentityFile = val
				}
			case "proxyjump":
				cur.ProxyJump, _, _ = strings.Cut(val, ",")
			}
		}
	}
	return out, sc.Err()
}

func isWild(s string) bool { return strings.ContainsAny(s, "*?!") }

type splitHost struct {
	name string
	pats []string
	note string
}

// splitBlock turns the names of a Host line into hosts. With a HostName, the
// first literal name is the host and the other names are its aliases. Without
// one, every name is its own host (ssh connects to what was typed), and
// wildcard patterns are not imported: as patterns of one host they would send
// every matching name to that host.
func splitBlock(patterns []string, hostName string) []splitHost {
	var lits, wild []string
	for _, p := range patterns {
		if isWild(p) {
			wild = append(wild, p)
		} else {
			lits = append(lits, p)
		}
	}
	if len(lits) == 0 {
		return []splitHost{{note: "pattern-only block " + strings.Join(patterns, " ")}}
	}
	if hostName != "" {
		return []splitHost{{name: lits[0], pats: append(append([]string{}, lits[1:]...), wild...)}}
	}
	var out []splitHost
	for _, n := range lits {
		out = append(out, splitHost{name: n, pats: []string{}})
	}
	if len(wild) > 0 {
		out[0].note = "patterns " + strings.Join(wild, " ") + " not imported (block has no HostName)"
	}
	return out
}

// SSHConfig imports Host blocks (and the keys they reference) from ssh_config files.
func SSHConfig(doc *vault.Document, paths []string) *Report {
	r := &Report{}
	type pending struct {
		e    *vault.Entry
		jump string
	}
	var jumps []pending
	importHost := func(path string, bl Block, name string, pats []string) {
		bad := !vault.ValidHostname(name) || (bl.HostName != "" && !vault.ValidHostname(bl.HostName)) ||
			(bl.User != "" && !vault.ValidUser(bl.User))
		for _, p := range pats {
			bad = bad || !vault.ValidPattern(p)
		}
		if bad {
			r.skip(path + ": host " + sshconfig.Alias(name) + " has unsupported characters")
			return
		}
		e := doc.FindKind(vault.KindHost, name)
		if e == nil {
			e = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, Name: name}
		}
		e.Hostname, e.User, e.Patterns = bl.HostName, bl.User, pats
		if e.Hostname == "" {
			e.Hostname = name
		}
		if bl.Port != "" {
			e.Port, _ = strconv.Atoi(bl.Port)
		}
		if bl.IdentityFile != "" {
			if c := credFor(doc, bl.IdentityFile); c != nil {
				e.CredentialID = c.ID
			} else {
				r.skip(name + ": identity " + bl.IdentityFile + " not importable")
			}
		}
		doc.Put(e)
		r.add("host " + name)
		if bl.ProxyJump != "" {
			jumps = append(jumps, pending{e, bl.ProxyJump})
		}
	}
	for _, path := range paths {
		if b, err := readSmallFile(path, 4<<20); err == nil && strings.HasPrefix(string(b), sshconfig.Header[:20]) {
			r.skip(path + ": generated file")
			continue
		}
		blocks, err := ParseSSHConfig(path)
		if err != nil {
			r.skip(path + ": " + err.Error())
			continue
		}
		for _, bl := range blocks {
			for _, h := range splitBlock(bl.Patterns, bl.HostName) {
				if h.note != "" {
					r.skip(path + ": " + h.note)
				}
				if h.name != "" {
					importHost(path, bl, h.name, h.pats)
				}
			}
		}
	}
	for _, p := range jumps {
		if j := doc.FindKind(vault.KindHost, p.jump); j != nil {
			p.e.JumpHost = j.ID
			doc.Put(p.e)
		} else {
			r.skip(p.e.Name + ": ProxyJump " + p.jump + " is not a known host")
		}
	}
	return r
}

// credFor resolves an IdentityFile path to a vault credential.
func credFor(doc *vault.Document, identity string) *vault.Entry {
	p := expand(identity)
	if strings.HasSuffix(p, ".pub") {
		if e, err := importKeyFile(doc, strings.TrimSuffix(p, ".pub"), ""); err == nil {
			return e // the private half sits next to it
		}
		b, err := readSmallFile(p, 16*1024)
		if err != nil {
			return nil
		}
		if c := doc.FindCredentialByPublic(string(b)); c != nil {
			return c
		}
		return doc.UpsertPublic(stem(p), string(b))
	}
	if e, err := importKeyFile(doc, p, ""); err == nil {
		return e
	}
	// maybe an existing credential already covers this key via its .pub
	if b, err := readSmallFile(p+".pub", 16*1024); err == nil {
		return doc.FindCredentialByPublic(string(b))
	}
	return nil
}

// Envs imports the legacy layout: <envDir>/<env>.hosts (one Host pattern per
// line), optional <env>.opts (User/ProxyJump lines) and <keyDir>/<env>.pub.
// Each env becomes a public-only credential "<env>" and a pattern host "<env>-env".
// Add the private half later with `sshvault add-key <env> <file>`.
func Envs(doc *vault.Document, envDir, keyDir string) *Report {
	r := &Report{}
	files, _ := filepath.Glob(filepath.Join(envDir, "*.hosts"))
	for _, hf := range files {
		env := stem(hf)
		var pats []string
		if f, err := os.Open(hf); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
					for _, p := range strings.Fields(l) {
						if vault.ValidPattern(p) {
							pats = append(pats, p)
						}
					}
				}
			}
			f.Close()
		}
		var cred *vault.Entry
		if pub, err := os.ReadFile(filepath.Join(keyDir, env+".pub")); err == nil {
			cred = doc.FindCredentialByPublic(string(pub))
			if cred == nil {
				cred = doc.UpsertPublic(env, string(pub))
				r.add("credential " + env + " (public only)")
			}
		} else {
			r.skip(env + ": no public key at " + filepath.Join(keyDir, env+".pub"))
		}
		if len(pats) == 0 {
			r.skip(env + ": no host patterns (credential only)")
			continue
		}
		h := doc.FindKind(vault.KindHost, env+"-env")
		if h == nil {
			h = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, Name: env + "-env"}
		}
		h.Patterns, h.Folder = pats, env
		if cred != nil {
			h.CredentialID = cred.ID
		}
		if ob, err := os.ReadFile(filepath.Join(envDir, env+".opts")); err == nil {
			for _, l := range strings.Split(string(ob), "\n") {
				k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
				switch strings.ToLower(k) {
				case "user":
					h.User = strings.TrimSpace(v)
				case "":
				default:
					r.skip(env + ": option " + k + " not imported")
				}
			}
		}
		doc.Put(h)
		r.add("host " + h.Name)
	}
	return r
}
