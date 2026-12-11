// Package termix is a small client for the Termix server API plus the
// two-way sync engine between a sshvault vault and Termix.
package termix

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"
)

type Client struct {
	base  string
	hc    *http.Client
	token string // API key (tmx_...) or JWT; empty = cookie session
}

func NewClient(baseURL string) *Client {
	jar, _ := cookiejar.New(nil)
	return &Client{base: strings.TrimRight(baseURL, "/"), hc: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

func (c *Client) SetToken(t string) { c.token = t }

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("termix: HTTP %d: %s", e.Status, e.Msg) }

func (c *Client) do(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", c.base) // cookie-authenticated writes pass an origin check
	req.Header.Set("User-Agent", "sshvault")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode/100 != 2 {
		var e struct{ Error string }
		_ = json.Unmarshal(data, &e)
		// only the server's own error message: a raw body (a proxy's page,
		// or a server echoing the request) can carry what was sent, and
		// these errors end up in the daemon log
		msg := e.Error
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		if resp.StatusCode == http.StatusForbidden && c.token != "" {
			msg += " (read-only API key: use a full-scope key, or set the sync direction to pull)"
		}
		return &apiError{resp.StatusCode, msg}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// LoginResult: when TOTPRequired is set, call VerifyTOTP with TempToken.
type LoginResult struct {
	TOTPRequired bool
	TempToken    string
}

func (c *Client) Login(username, password string) (*LoginResult, error) {
	var r struct {
		Success      bool   `json:"success"`
		RequiresTOTP bool   `json:"requires_totp"`
		RequiresSF   bool   `json:"requires_second_factor"`
		TempToken    string `json:"temp_token"`
	}
	if err := c.do("POST", "/users/login", map[string]any{"username": username, "password": password}, &r); err != nil {
		return nil, err
	}
	return &LoginResult{TOTPRequired: r.RequiresTOTP || r.RequiresSF, TempToken: r.TempToken}, nil
}

func (c *Client) VerifyTOTP(tempToken, code string) error {
	return c.do("POST", "/users/totp/verify-login", map[string]any{"temp_token": tempToken, "totp_code": code}, nil)
}

// EnsureUnlocked makes sure the server can decrypt this user's data (an API
// key session after a server restart needs the password once).
func (c *Client) EnsureUnlocked(password string) error {
	var st struct {
		Unlocked bool `json:"unlocked"`
	}
	if err := c.do("GET", "/users/data-status", nil, &st); err != nil {
		return err
	}
	if st.Unlocked {
		return nil
	}
	if password == "" {
		return fmt.Errorf("termix: user data is locked on the server; a password login is needed once")
	}
	return c.do("POST", "/users/unlock-data", map[string]any{"password": password}, nil)
}

// Obj is a loosely typed Termix record. Hosts carry many settings sshvault
// does not own, so updates read the full object, change fields and send it back.
type Obj map[string]any

// num converts a JSON number (float64) or a Go integer to int.
func num(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	}
	return 0
}

func (o Obj) ID() int             { return num(o["id"]) }
func (o Obj) Str(k string) string { s, _ := o[k].(string); return s }
func (o Obj) Int(k string) int    { return num(o[k]) }
func (o Obj) Tags() []string {
	var out []string
	switch t := o["tags"].(type) {
	case []string:
		out = append(out, t...)
	case []any:
		for _, v := range t {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.Split(t, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// UpdatedAt parses both "2006-01-02 15:04:05" and RFC 3339 timestamps.
func (o Obj) UpdatedAt() time.Time {
	s := o.Str("updatedAt")
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05"} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t
		}
	}
	return time.Time{}
}

// JumpHostID returns the first jump host id, or 0.
func (o Obj) JumpHostID() int {
	var list []any
	switch j := o["jumpHosts"].(type) {
	case []any:
		list = j
	case string:
		_ = json.Unmarshal([]byte(j), &list)
	}
	if len(list) > 0 {
		if m, ok := list[0].(map[string]any); ok {
			return num(m["hostId"])
		}
	}
	return 0
}

func (c *Client) ListCredentials() ([]Obj, error) {
	var out []Obj
	return out, c.do("GET", "/credentials", nil, &out)
}
func (c *Client) GetCredential(id int) (Obj, error) {
	var out Obj
	return out, c.do("GET", fmt.Sprintf("/credentials/%d", id), nil, &out)
}
func (c *Client) CreateCredential(body map[string]any) (Obj, error) {
	var out Obj
	return out, c.do("POST", "/credentials", body, &out)
}
func (c *Client) UpdateCredential(id int, body map[string]any) error {
	return c.do("PUT", fmt.Sprintf("/credentials/%d", id), body, nil)
}
func (c *Client) DeleteCredential(id int) error {
	return c.do("DELETE", fmt.Sprintf("/credentials/%d", id), nil, nil)
}

func (c *Client) ListHosts() ([]Obj, error) {
	var out []Obj
	return out, c.do("GET", "/host/db/host", nil, &out)
}
func (c *Client) CreateHost(body map[string]any) (Obj, error) {
	var out Obj
	return out, c.do("POST", "/host/db/host", body, &out)
}

// UpdateHost sends the full object (PUT replaces: a partial body resets notes/pin/etc).
//
// Termix tracks which "core" settings a host owns in defaultOverrides.core;
// any other core setting is re-filled from the (built-in or folder) default on
// write, silently discarding our change (seen with jumpHosts). So mark the
// settings sshvault writes. sshPort is not written by sshvault: left alone.
func (c *Client) UpdateHost(id int, h Obj) error {
	h.MarkOwned("auth", "username", "jumpHosts")
	return c.do("PUT", fmt.Sprintf("/host/db/host/%d", id), h, nil)
}
func (c *Client) DeleteHost(id int) error {
	return c.do("DELETE", fmt.Sprintf("/host/db/host/%d", id), nil, nil)
}

// RevealHostSecret returns a host's secret (field: password|key|keyPassword).
// For credential-backed hosts the server resolves the credential's secret.
func (c *Client) RevealHostSecret(id int, field string) (string, error) {
	var r struct{ Value string }
	err := c.do("GET", fmt.Sprintf("/host/db/host/%d/password?field=%s", id, field), nil, &r)
	return r.Value, err
}

// Connect logs in (or installs an API key) and makes sure the server can
// decrypt the user's data. totp is called only if a second factor is required.
func Connect(baseURL, user, password, apiKey string, totp func() (string, error)) (*Client, error) {
	c := NewClient(baseURL)
	if apiKey != "" {
		c.SetToken(apiKey)
	} else {
		r, err := c.Login(user, password)
		if err != nil {
			return nil, err
		}
		if r.TOTPRequired {
			if totp == nil {
				return nil, fmt.Errorf("termix: two-factor code required; use an API key for unattended sync")
			}
			code, err := totp()
			if err != nil {
				return nil, err
			}
			if err := c.VerifyTOTP(r.TempToken, code); err != nil {
				return nil, err
			}
		}
	}
	return c, c.EnsureUnlocked(password)
}

// MarkOwned adds keys to defaultOverrides.core so the server keeps the
// values we send instead of re-applying inherited defaults.
func (o Obj) MarkOwned(keys ...string) {
	ov, _ := o["defaultOverrides"].(map[string]any)
	if ov == nil {
		return // field absent: the server infers ownership from the values
	}
	core, _ := ov["core"].([]any)
	have := map[string]bool{}
	for _, v := range core {
		if s, ok := v.(string); ok {
			have[s] = true
		}
	}
	for _, k := range keys {
		if !have[k] {
			core = append(core, k)
			have[k] = true
		}
	}
	ov["core"] = core
}
