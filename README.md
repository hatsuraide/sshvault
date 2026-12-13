# sshvault

Your SSH keys, passwords and hosts in one encrypted file. sshvault serves them to `ssh` as an agent,
writes your ssh config and can sync with [Termix](https://github.com/Termix-SSH/Termix). One Go binary, Linux.

- Plain `ssh`, `git` and AI agents just work through `SSH_AUTH_SOCK`.
- Each host gets exactly its key (`IdentitiesOnly`), so no more "too many authentication failures".
  Hosts with a password and hosts outside the vault get no agent keys either: ssh asks for the password.
- Put the vault in a synced folder to share it between devices. Edits from both sides are merged.
- Unlocks at login from your keyring. Keys can always be exported again.

## Install

Get the binary from the [releases](https://github.com/hatsuraide/sshvault/releases), then:

```sh
chmod +x sshvault-linux-amd64 && ./sshvault-linux-amd64 install
```

This puts it in `~/.local/bin`, starts a systemd user service and takes over the standard
ssh-agent socket. `sshvault uninstall --restore-agent` undoes it and keeps your vault.

## Use it

Run `sshvault` to open the TUI. The first start creates the vault. Then add a key and a host and `ssh <host>`.

Already have keys? `sshvault import ssh-config` or `sshvault import keys ~/.ssh`.

Your `~/.ssh/config` needs `Include ~/.ssh/config.d/*.conf`. The Settings tab tells you if it's missing.

The same things work without the TUI:

```sh
sshvault add-key deploy ~/.ssh/id_ed25519 --user root
sshvault add-host web 10.0.0.5 --cred deploy
ssh web
```

`sshvault help` lists every command.

## Hosts with a password

```sh
sshvault ssh nas                 # logs in, the stored password is entered for you
sshvault ssh admin@10.0.0.5 df -h # by address works too
```

For hosts whose credential is a password (for example Termix hosts with password auth), the daemon
starts ssh on your terminal and enters the password itself; it is never shown. An unknown host key or
a second factor is asked on the terminal as usual. For other hosts `sshvault ssh` is plain `ssh`.
Plain `ssh nas` goes straight to the password prompt.

## Proxies (Tor and others)

```sh
sshvault add-host hidden abcdefgh.onion --socks5 127.0.0.1:9150     # through Tor
sshvault add-host office 10.1.0.5 --proxy-command 'cloudflared access ssh --hostname %h'
```

A host with a SOCKS5 proxy gets `ProxyCommand sshvault proxy <proxy> %h %p` in the ssh config. The
proxy resolves the name, so `.onion` addresses work. The proxy is synced with Termix's SOCKS5 setting
(proxy logins and chains are not). A ProxyCommand of your own wins over the SOCKS5 proxy and stays in
the vault: Termix has no such field, and synced or imported data never sets it, since it runs on your
machine. A jump host wins over both; give the jump host the proxy instead.

## sudo for scripts and AI agents

```sh
sshvault sudo-password web                       # store the host's sudo password once
sshvault sudo web -- systemctl restart nginx     # run a command as root
cat site.conf | sshvault sudo web -- tee /etc/nginx/sites-enabled/site.conf
```

The daemon runs ssh and enters the sudo password itself. The caller never sees it, which lets
an agent use sudo without being handed the password. `sshvault help agents` prints
instructions to paste into an agent's `AGENTS.md` or `CLAUDE.md`. Turn it off with the
`sshvault sudo` setting.

Hosts that log in with a password credential (for example Termix hosts with password auth) work
too: ssh gets the login password from the daemon through a one-time askpass helper, and offers no
agent keys. Without a sudo password of its own, such a host uses the login password for sudo.

This keeps cooperative agents and scripts away from the password; it is not a security boundary
against a program that wants it. Anything running as your user can read the keyring and open the
vault, change your ssh files or the sshvault binary, and with root on a host (which `sshvault sudo`
gives) it can replace sudo there and catch the next password. Give such programs their own user, and
use a different sudo password per host so one leak does not open the others.

## Termix

```sh
sshvault termix setup --url https://termix.example.com --user me   # add --api-key for a tmx_ key
sshvault sync --dry-run
```

After that the daemon syncs on its own. The newer side wins. Deletions only sync with Sync deletions on (Termix form in the TUI) or `--prune`.
For unattended sync, use an account without 2FA or a full-scope API key. A read-only key can only pull.

## Good to know

- Lose the passphrase and the vault is gone. There is no recovery.
- With keyring unlock on, your unlocked desktop session can open the vault.
- Revealing, copying or exporting a secret puts it in plain text where you sent it.
  The TUI marks copied secrets as sensitive (so clipboard managers skip them) and clears them
  after 30 s, also when you quit earlier.
- The daemon checks for new releases and shows them on the Status tab of the TUI (`U` installs)
  and in `sshvault status`. Update by hand with `sshvault update`, or turn on Auto-update on the
  Settings tab to have it install them by itself.
- Hosts not in the vault get no agent keys (the generated config ends with `Host *` /
  `IdentitiesOnly yes`), so add hosts you log in to with a key, or turn on "Keys for other hosts"
  on the Settings tab (`agentKeysForAllHosts`) to have ssh offer every key again.
- Settings live in `~/.config/sshvault/settings.json`. Change them in the TUI.
  Move the vault with `m` on the Settings tab or with `sshvault move-vault <path>`.
