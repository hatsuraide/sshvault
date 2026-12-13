# sshvault: notes for contributors and AI agents

Single Go binary (no cgo): encrypted vault file + ssh-agent daemon + ssh config generator + Termix sync + Bubble Tea TUI.

## Layout
- `cmd/sshvault`: CLI dispatch (`cli.go`, `import.go`, `termix.go`, `daemon.go`), `main.go` (usage; no args on a TTY opens the TUI).
- `internal/vault`: document model, age encryption, per-entry merge (`Merge`: newest `UpdatedAt` wins, tombstones), `Store` (atomic save, conflicted-copy merge, `Refresh`/`SaveMerged`).
- `internal/agent`: daemon: agent socket, control socket (`<sock>.ctl`, JSON), vault watcher (polls mtime), keyring retry, periodic `SyncFunc`, `sshvault sudo` / `sshvault ssh` (daemon runs ssh; login passwords go through a one-time askpass helper, `askpass.go`).
- `internal/sshconfig`: renders `Host` blocks and `.pub` files (`IdentityFile <pub>` + `IdentitiesOnly`).
- `internal/socks`: SOCKS5 client behind `sshvault proxy`, the ProxyCommand for hosts with a SOCKS5 proxy.
- `internal/importer`: key files, ssh_config, legacy `ssh-envs`.
- `internal/termix`: API client (`client.go`) and sync engine (`sync.go`, works against the `Remote` interface; tests use a fake).
- `internal/app`: actions shared by CLI and TUI. `internal/tui`: Bubble Tea UI (thin layer; model tests drive it with key messages).
- `internal/install`: `install`/`uninstall` (copy binary, systemd user unit, environment.d).
- `internal/settings`, `internal/keyring`: settings.json, Secret Service.

## Rules
- Run `gofmt`, `go vet ./...`, `go test ./...` before committing.
- Tests and manual runs must be isolated: set `HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_RUNTIME_DIR` to a temp dir, `keyringUnlock:false`, and pass secrets with `SSHVAULT_PASSPHRASE`, `SSHVAULT_TERMIX_PASSWORD` / `SSHVAULT_TERMIX_APIKEY`. Never use the real keyring in tests. `vault.WorkFactor` is lowered in tests.
- Never print secrets (keys, passwords, tokens) into logs, dry-run output or error messages.
- No `Co-Authored-By` trailers in commits.
- Never use the maintainer's real data anywhere in the repo (code, tests, docs, help examples, commit messages, release notes): no real host names, users, IPs, domains, machine names, Termix URLs or anything read from the real vault, Termix or `~/.ssh`. Use generic placeholders (`web`, `nas`, `admin`, `10.0.0.5`, `example.com`).

## Termix API quirks (verified against v26.12.0)
- Login: `POST /users/login` sets a `jwt` cookie; writes need an `Origin` header equal to the base URL. 2FA responses carry `requires_totp`/`requires_second_factor` + `temp_token`; finish with `POST /users/totp/verify-login`.
- `GET /credentials/:id` never returns the private key. It is read through a host that uses the credential: `GET /host/db/host/:id/password?field=key`.
- Host `PUT` **replaces** the host: send the full object you read (a minimal body resets notes/pin/...). Termix also tracks owned core settings in `defaultOverrides.core`; fields not listed are re-filled from defaults, so `UpdateHost` marks `auth`, `username`, `jumpHosts` as owned.
- Timestamps: credentials `YYYY-MM-DD HH:MM:SS`, hosts RFC 3339. Both are UTC.
- API keys: only `scopes: ["full"]` can write; omitted scopes = read-only.

## Release
Publishing a GitHub release runs `.github/workflows/release.yml`, which builds `sshvault-linux-{amd64,arm64}` and uploads them. The version comes from the tag via `-X main.version`. Each binary gets a `.sha256` next to it (checked by the updater). The workflow also writes a `.sig` (`tools/sign`, `RELEASE_SIGNING_KEY` secret) only because 0.1.14 required signatures; newer versions ignore it. Installed daemons poll the latest release (`internal/update`: GitHub API, falling back to the `releases/latest` redirect and fixed download URLs when the API is rate limited). By default they only report it (status, TUI `U`); with `autoUpdate` on (default off since 0.1.16, but older settings files store `true`) they replace themselves within hours; development builds (non `X.Y.Z` versions) never update.
