# sshvault

One small Go binary that keeps your SSH keys, passwords and hosts in **one encrypted file**,
serves them to `ssh` as an **ssh-agent**, writes the matching **`~/.ssh/config`**, and syncs
with a [Termix](https://github.com/Termix-SSH/Termix) server.

- **Credential vault**: private keys and passwords in a single [age](https://age-encryption.org)-encrypted file (passphrase, scrypt). Copy it to another device or keep it in a synced folder: edits made on two devices are merged entry by entry (newest wins).
- **Agent**: sshvault runs its own `ssh-agent` socket from the vault (or pushes keys into an agent you already run). Plain `ssh`, `git`, and AI agents just use `SSH_AUTH_SOCK`.
- **Hosts and key selection**: hosts, ports, users, jump hosts and which key belongs to which host (or pattern like `*.lan`). The generated config uses `IdentityFile <pubkey>` + `IdentitiesOnly yes`, so ssh offers only the right key.
- **Readable/exportable keys**: `sshvault export-key NAME` (or `x` in the TUI) writes the plain private key back out.
- **Automatic**: the daemon unlocks at login from your Secret Service keyring, reloads when the vault file changes, and syncs with Termix on a timer.
- **TUI**: run `sshvault` with no arguments. Everything in the TUI is also available as a command.

## Install

Download the binary from the [releases page](https://github.com/hatsuraide/sshvault/releases) and let it install itself:

```sh
chmod +x ./sshvault-linux-amd64
./sshvault-linux-amd64 install
```

`install` copies the binary to `~/.local/bin/sshvault`, writes a systemd **user** service, and starts it.
It also disables the stock `ssh-agent.socket`/`ssh-agent.service` and takes over the same socket path
(`$XDG_RUNTIME_DIR/ssh-agent.socket`), so an existing `SSH_AUTH_SOCK` keeps working.
Use `install --keep-old-agent` to leave the old units alone (then point `agent.socket` elsewhere in the settings).

From source: `go build -o sshvault ./cmd/sshvault` (Go, no cgo).

Remove it with `sshvault uninstall` (add `--restore-agent` to re-enable the stock agent). Your vault is never deleted.

## First run

```sh
sshvault            # opens the TUI; the wizard creates the vault
```

or with commands:

```sh
sshvault init
sshvault add-key deploy ~/.ssh/id_ed25519 --user root
sshvault add-host web 10.0.0.5 --port 2222 --cred deploy --folder prod
sshvault unlock     # caches the passphrase in the keyring; the daemon loads the keys
ssh web
```

Make sure `~/.ssh/config` contains `Include ~/.ssh/config.d/*.conf` (sshvault prints a note if it does not).

Import what you already have: `sshvault import keys <file|dir>`, `sshvault import ssh-config`.

## Commands

| Command | |
|---|---|
| `sshvault` / `tui` | interactive TUI |
| `init`, `unlock`, `lock [--forget]`, `status` | vault and daemon state |
| `list [hosts\|credentials]`, `show NAME [--secrets]` | inspect |
| `add-key`, `add-password`, `add-host`, `rm` | edit (same name = update) |
| `sudo-password <host> [--clear]` | set the host's sudo password (prompted). Like in Termix it belongs to the host. Never offered to ssh; synced two-way with the Termix host's `sudoPassword`. An empty local value never clears the one on Termix. |
| `move-vault <path\|dir>` | move the vault file, e.g. into a synced folder. The settings, the keyring entry and the running daemon switch over, then the old file is removed. A path ending in `/` is a folder (created if needed). If a vault with the same passphrase is already there, both are merged. |
| `export-key NAME` | print a private key |
| `import keys\|ssh-config\|envs` | bring in existing setups |
| `sshconfig [--print]` | (re)generate the ssh config |
| `termix setup`, `sync [--dry-run] [--prune] [--direction D]` | Termix |
| `daemon`, `install`, `uninstall` | service |

The passphrase is prompted or read from `$SSHVAULT_PASSPHRASE` (the daemon also auto-unlocks from it). Passphrases of imported keys can be given with `$SSHVAULT_KEY_PASSPHRASE` instead of `--passphrase`, which is visible in `ps`. `$SSHVAULT_VAULT` and `$SSHVAULT_SOCKET` override the vault and agent socket paths. Hostnames, users and patterns with spaces, quotes, `%` or other special characters are rejected (they would otherwise be injected into the generated ssh config), also when they come from Termix.

## Settings

`~/.config/sshvault/settings.json` (edit it in the TUI's Settings tab):

| Key | Meaning |
|---|---|
| `vaultPath` | the vault file (default `~/.local/share/sshvault/vault.svlt`). Change it with `move-vault` or `m` on the TUI's Settings tab, which move the file while the daemon keeps running |
| `agent.mode` | `own` (default), `push` (load keys into `agent.pushTarget`) or `both` |
| `agent.socket` | the socket `SSH_AUTH_SOCK` points to |
| `keyringUnlock` | cache the passphrase in the Secret Service keyring so the daemon unlocks at login |
| `sshConfigPath` | generated ssh config (default `~/.ssh/config.d/sshvault.conf`) |
| `termix.*` | `enabled`, `url`, `username`, `direction` (`two-way`/`push`/`pull`), `intervalSeconds` |

## Termix sync

```sh
sshvault termix setup --url https://termix.example.com --user me      # password, verified, stored in the keyring
sshvault termix setup --url ... --user me --api-key                   # or a tmx_ API key
sshvault sync --dry-run
sshvault sync
```

- Vault credentials map to Termix credentials; hosts use `authType: credential`. Private keys come back through a host that uses the credential, so a credential no host uses is pulled as public-key-only.
- Per entry the **newest `updatedAt` wins**. Nothing is deleted on either side unless you pass `--prune`.
- Pattern-only hosts (no hostname) stay local. Only the first jump host is synced.
- **Unattended sync (the daemon) needs a password without 2FA or a full-scope API key.** An admin creates one with `POST /users/api-keys` and `"scopes": ["full"]`, plus `userId` and `name` (omitting scopes gives a read-only key, which can only pull). A TOTP code cannot be reused within the same 30 seconds.

## Security notes

- The vault is encrypted with a passphrase (age/scrypt); there is no recovery if you lose it.
- With keyring unlock enabled, anyone who can read your unlocked desktop keyring can unlock the vault.
- `show --secrets`, `export-key` and the TUI's reveal/export print or write **plaintext** secrets.
- Termix credentials live on your Termix server under that server's own protection.
- The agent socket and control socket are mode 0600 in `$XDG_RUNTIME_DIR`. Keys are managed by the vault: `ssh-add` is refused.

## Development

```sh
go test ./...
```

Tests never touch your real keyring, `~/.ssh` or Termix. See `CLAUDE.md` for the layout and the Termix API quirks.
