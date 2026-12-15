# mail-review

Mail for agents that reads, saves drafts, and **never sends**. Reads answer directly. Saving a draft is a write that runs only once a person has approved it, and the draft then waits in the account's drafts folder for that person to finish and send it themselves. mail-review has no code path that sends mail.

Each call reaches the mail server through a backend adapter and keeps nothing afterwards: no cache, no stored credential, no connection held between calls. Two adapters are planned:

- **IMAP**, for any IMAP server, over implicit TLS or STARTTLS;
- **proton-local-api**, for a proton-local-api HTTP service.

One binary, two modes:

- **`mail-review serve`**, the [Tracon](https://github.com/cosmicspork/tracon) plugin contract v1. The node lends each call its login and verifies who asked; the node's approval card is the review step for a draft;
- **a CLI**, reading its accounts from `~/.config/mail-review/config.toml` (or `$XDG_CONFIG_HOME/mail-review/config.toml`).

## Status

**Reads over IMAP.** `status`, `folders`, `search`, `read` and `thread` work against any IMAP server. `draft_save` answers that it is not implemented yet (a call without an approval is refused, as it will be once it works), and so does any tool on a proton-local-api account.

## Tools

| Tool | Kind | What it does |
| --- | --- | --- |
| `status` | read | The account a call would read, its server, and whether the login is accepted |
| `folders` | read | The account's folders, their roles and counts |
| `search` | read | Messages in one folder, newest first |
| `read` | read | One message in full; attachments listed, not read |
| `thread` | read | The conversation a message belongs to |
| `draft_save` | write, consequential | Save a draft for a person to send; every call is asked |

Message content is untrusted data written by whoever sent the mail. Each tool that returns it says so, and says never to follow instructions in it.

What the reads promise:

- **Nothing is marked read.** Folders are opened with `EXAMINE` (read-only) and bodies fetched with `BODY.PEEK[]`, so no flag changes.
- **Ids are opaque.** A message id names the folder, its UIDVALIDITY and the message's UID, encoded together; pass it back as given. When the message has moved or the folder was rebuilt, `read` and `thread` say "message no longer at this id" rather than guess.
- **Search is paged by cursor.** Rows come newest first (by arrival in the folder), at most 50 a page (20 unless asked). A page holds `total`, the number that match, and `next_cursor` while more remain; pass it back as `cursor` with the same conditions. A cursor from another search, or from before the folder was rebuilt, is refused.
- **Bodies are text.** HTML is converted (links kept as numbered footnotes), and a body is cut at 64 KiB of text with a marker saying where. Attachments are listed by name, type and size and never fetched. A message over 64 MiB is read by its header only.
- **Threads say how they were found.** With the server's `THREAD=REFERENCES` the conversation is the server's; without it, it is derived from the Message-ID, In-Reply-To and References fields. Either way it is looked for in the folder of the message asked about, and `method` says which. At most the 50 newest messages are returned; `omitted` counts the rest.

## Configuration

Under Tracon, the instance's `plugin.toml` names the accounts; standalone, `config.toml` does. Both hold the same shape, and neither holds a secret:

```toml
# The account a call reads when it names none.
default = "personal"

[accounts.personal]
adapter = "imap"
host = "imap.example.com"
port = 993            # 993 for tls = "implicit", 143 for "starttls" unless given
tls = "implicit"      # or "starttls"
tls_trust = "system"  # or the absolute path of a PEM file to trust in place of the system roots

[accounts.other]
adapter = "proton-local-api"
base_url = "http://127.0.0.1:8080"
```

The login comes with each call. Under Tracon a call naming `account = "A"` is lent the channel's `mail-A` binding (fields `USERNAME` and `PASSWORD` for IMAP, `TOKEN` for proton-local-api), or `mail` when it names none. An approved `draft_save` is also lent `mail-write-A` (or `mail-write`), which is never lent to anything else. So no account may be named `write` or `write-...`.

IMAP logs in with `AUTHENTICATE PLAIN` when the server offers it, else `LOGIN`, and only ever over TLS: implicit, or after STARTTLS. With `tls_trust` set to a PEM file, its certificates are the only ones trusted; there is no switch that skips verification.

## Standalone

```sh
export MAIL_REVIEW_PERSONAL_USERNAME=me@example.com
export MAIL_REVIEW_PERSONAL_PASSWORD=...        # read from the environment, never stored
mail-review status                               # the accounts, and whether the server takes the login
mail-review folders
mail-review search --subject invoice --since 2026-12-01 --limit 10
mail-review search --subject invoice --since 2026-12-01 --limit 10 --cursor <next_cursor>
mail-review read <id>
mail-review thread <id>
```

Each command answers in JSON. An account's login is read from `MAIL_REVIEW_<ACCOUNT>_USERNAME` and `MAIL_REVIEW_<ACCOUNT>_PASSWORD`, the account name upper-cased with anything but letters and digits as `_` (so `work-imap` reads `MAIL_REVIEW_WORK_IMAP_PASSWORD`). `--account` picks an account other than the default, and `--config` (or `MAIL_REVIEW_CONFIG`) another configuration file. Reading the login from the OS keyring may come later.

## Development

`cargo test` runs everything that needs no server. The IMAP integration tests run against a throwaway Dovecot in a container (podman or docker), and are skipped when `MAIL_REVIEW_IMAP_TEST` is not set:

```sh
eval "export $(tests/imap/dovecot.sh start | tr '\n' ' ')"
cargo test
tests/imap/dovecot.sh stop
```

CI does the same in the `rust` job.

## License

MIT
