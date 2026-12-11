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

func expand(path string) string {
	if strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, path[2:])
	}
	return path
}

func stem(path string) string {
	base := filepath.Base(path)
	return strings.TrimSuffix(base, filepath.Ext(base))
}

// Keys imports private key files (or every key file in the given directories).
func Keys(doc *vault.Document, paths []string, passphrase string) *Report {
	report := &Report{}
	var files []string
	for _, path := range paths {
		path = expand(path)
		info, err := os.Stat(path)
		if err != nil {
			report.skip(path + ": " + err.Error())
			continue
		}
		if !info.IsDir() {
			files = append(files, path)
			continue
		}
		dirEntries, _ := os.ReadDir(path)
		for _, dirEntry := range dirEntries {
			name := dirEntry.Name()
			notAKey := strings.HasSuffix(name, ".pub") || name == "known_hosts" || name == "authorized_keys" || name == "config"
			if !dirEntry.Type().IsRegular() || notAKey {
				continue
			}
			files = append(files, filepath.Join(path, name))
		}
	}
	for _, file := range files {
		if _, err := importKeyFile(doc, file, passphrase); err != nil {
			report.skip(fmt.Sprintf("%s: %v", file, err))
		} else {
			report.add("key " + stem(file))
		}
	}
	return report
}

// readSmallFile reads a regular file of at most limit bytes. It never opens
// FIFOs, devices or huge files (an IdentityFile pointing at /dev/zero or a
// FIFO must not hang or exhaust memory).
func readSmallFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("file too large")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, limit))
}

func importKeyFile(doc *vault.Document, path, passphrase string) (*vault.Entry, error) {
	raw, err := readSmallFile(path, 64*1024)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(string(raw), "PRIVATE KEY") {
		return nil, fmt.Errorf("not a private key")
	}
	name := stem(path)
	// If the vault already knows this key's public half under another name, reuse it.
	if pub, err := vault.PublicFromPrivate(raw, passphrase); err == nil {
		if existing := doc.FindCredentialByPublic(pub); existing != nil {
			name = existing.Name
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
	var current *Block
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, " ")
		if !ok {
			key, value, ok = strings.Cut(line, "=")
		}
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimPrefix(strings.TrimSpace(value), "=") // "Key = value"
		value = strings.Trim(strings.TrimSpace(value), `"`)
		switch key {
		case "host":
			out = append(out, Block{Patterns: strings.Fields(value)})
			current = &out[len(out)-1]
		case "match":
			current = nil
		case "hostname", "user", "port", "identityfile", "proxyjump":
			if current == nil {
				continue
			}
			switch key {
			case "hostname":
				current.HostName = value
			case "user":
				current.User = value
			case "port":
				current.Port = value
			case "identityfile":
				if current.IdentityFile == "" {
					current.IdentityFile = value
				}
			case "proxyjump":
				current.ProxyJump, _, _ = strings.Cut(value, ",")
			}
		}
	}
	return out, scanner.Err()
}

func isWild(s string) bool { return strings.ContainsAny(s, "*?!") }

type splitHost struct {
	name     string
	patterns []string
	note     string
}

// splitBlock turns the names of a Host line into hosts. With a HostName, the
// first literal name is the host and the other names are its aliases. Without
// one, every name is its own host (ssh connects to what was typed), and
// wildcard patterns are not imported: as patterns of one host they would send
// every matching name to that host.
func splitBlock(patterns []string, hostName string) []splitHost {
	var literals, wild []string
	for _, pattern := range patterns {
		if isWild(pattern) {
			wild = append(wild, pattern)
		} else {
			literals = append(literals, pattern)
		}
	}
	if len(literals) == 0 {
		return []splitHost{{note: "pattern-only block " + strings.Join(patterns, " ")}}
	}
	if hostName != "" {
		return []splitHost{{name: literals[0], patterns: append(append([]string{}, literals[1:]...), wild...)}}
	}
	var out []splitHost
	for _, name := range literals {
		out = append(out, splitHost{name: name, patterns: []string{}})
	}
	if len(wild) > 0 {
		out[0].note = "patterns " + strings.Join(wild, " ") + " not imported (block has no HostName)"
	}
	return out
}

// SSHConfig imports Host blocks (and the keys they reference) from ssh_config files.
func SSHConfig(doc *vault.Document, paths []string) *Report {
	report := &Report{}
	type pendingJump struct {
		host *vault.Entry
		jump string
	}
	var jumps []pendingJump
	importHost := func(path string, block Block, name string, patterns []string) {
		bad := !vault.ValidHostname(name) || (block.HostName != "" && !vault.ValidHostname(block.HostName)) ||
			(block.User != "" && !vault.ValidUser(block.User))
		for _, pattern := range patterns {
			bad = bad || !vault.ValidPattern(pattern)
		}
		if bad {
			report.skip(path + ": host " + sshconfig.Alias(name) + " has unsupported characters")
			return
		}
		host := doc.FindKind(vault.KindHost, name)
		if host == nil {
			host = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, Name: name}
		}
		host.Hostname, host.User, host.Patterns = block.HostName, block.User, patterns
		if host.Hostname == "" {
			host.Hostname = name
		}
		if block.Port != "" {
			host.Port, _ = strconv.Atoi(block.Port)
		}
		if block.IdentityFile != "" {
			if cred := credFor(doc, block.IdentityFile); cred != nil {
				host.CredentialID = cred.ID
			} else {
				report.skip(name + ": identity " + block.IdentityFile + " not importable")
			}
		}
		doc.Put(host)
		report.add("host " + name)
		if block.ProxyJump != "" {
			jumps = append(jumps, pendingJump{host, block.ProxyJump})
		}
	}
	for _, path := range paths {
		if data, err := readSmallFile(path, 4<<20); err == nil && strings.HasPrefix(string(data), sshconfig.Header[:20]) {
			report.skip(path + ": generated file")
			continue
		}
		blocks, err := ParseSSHConfig(path)
		if err != nil {
			report.skip(path + ": " + err.Error())
			continue
		}
		for _, block := range blocks {
			for _, split := range splitBlock(block.Patterns, block.HostName) {
				if split.note != "" {
					report.skip(path + ": " + split.note)
				}
				if split.name != "" {
					importHost(path, block, split.name, split.patterns)
				}
			}
		}
	}
	for _, pending := range jumps {
		if jump := doc.FindKind(vault.KindHost, pending.jump); jump != nil {
			pending.host.JumpHost = jump.ID
			doc.Put(pending.host)
		} else {
			report.skip(pending.host.Name + ": ProxyJump " + pending.jump + " is not a known host")
		}
	}
	return report
}

// credFor resolves an IdentityFile path to a vault credential.
func credFor(doc *vault.Document, identity string) *vault.Entry {
	path := expand(identity)
	if strings.HasSuffix(path, ".pub") {
		if cred, err := importKeyFile(doc, strings.TrimSuffix(path, ".pub"), ""); err == nil {
			return cred // the private half sits next to it
		}
		pub, err := readSmallFile(path, 16*1024)
		if err != nil {
			return nil
		}
		if cred := doc.FindCredentialByPublic(string(pub)); cred != nil {
			return cred
		}
		return doc.UpsertPublic(stem(path), string(pub))
	}
	if cred, err := importKeyFile(doc, path, ""); err == nil {
		return cred
	}
	// maybe an existing credential already covers this key via its .pub
	if pub, err := readSmallFile(path+".pub", 16*1024); err == nil {
		return doc.FindCredentialByPublic(string(pub))
	}
	return nil
}

// readPatternsFile reads the valid Host patterns of an ssh-envs .hosts file:
// whitespace separated, blank lines and # comments ignored.
func readPatternsFile(path string) []string {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var patterns []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, pattern := range strings.Fields(line) {
			if vault.ValidPattern(pattern) {
				patterns = append(patterns, pattern)
			}
		}
	}
	return patterns
}

// Envs imports the legacy layout: <envDir>/<env>.hosts (one Host pattern per
// line), optional <env>.opts (User lines; other options are reported as not
// imported) and <keyDir>/<env>.pub. Each env becomes a public-only credential
// "<env>" and a pattern host "<env>-env". Add the private half later with
// `sshvault add-key <env> <file>`.
func Envs(doc *vault.Document, envDir, keyDir string) *Report {
	report := &Report{}
	hostsFiles, _ := filepath.Glob(filepath.Join(envDir, "*.hosts"))
	for _, hostsFile := range hostsFiles {
		env := stem(hostsFile)
		patterns := readPatternsFile(hostsFile)
		var cred *vault.Entry
		if pub, err := os.ReadFile(filepath.Join(keyDir, env+".pub")); err == nil {
			cred = doc.FindCredentialByPublic(string(pub))
			if cred == nil {
				cred = doc.UpsertPublic(env, string(pub))
				report.add("credential " + env + " (public only)")
			}
		} else {
			report.skip(env + ": no public key at " + filepath.Join(keyDir, env+".pub"))
		}
		if len(patterns) == 0 {
			report.skip(env + ": no host patterns (credential only)")
			continue
		}
		host := doc.FindKind(vault.KindHost, env+"-env")
		if host == nil {
			host = &vault.Entry{ID: uuid.NewString(), Kind: vault.KindHost, Name: env + "-env"}
		}
		host.Patterns, host.Folder = patterns, env
		if cred != nil {
			host.CredentialID = cred.ID
		}
		if opts, err := os.ReadFile(filepath.Join(envDir, env+".opts")); err == nil {
			for _, line := range strings.Split(string(opts), "\n") {
				option, value, _ := strings.Cut(strings.TrimSpace(line), " ")
				switch strings.ToLower(option) {
				case "user":
					host.User = strings.TrimSpace(value)
				case "":
				default:
					report.skip(env + ": option " + option + " not imported")
				}
			}
		}
		doc.Put(host)
		report.add("host " + host.Name)
	}
	return report
}
