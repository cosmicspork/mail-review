# mail-review

Mail for agents that reads, saves drafts, and **never sends**. Reads answer directly. Saving a draft is a write that runs only once a person has approved it, and the draft then waits in the account's drafts folder for that person to finish and send it themselves. mail-review has no code path that sends mail.

Each call reaches the mail server through a backend adapter and keeps nothing afterwards: no cache, no stored credential, no connection held between calls. Two adapters:

- **IMAP**, for any IMAP server, over implicit TLS or STARTTLS;
- **proton-local-api**, for a [proton-local-api](https://github.com/cosmicspork/proton-local-api) service, which holds a Proton mailbox decrypted on your own machine and serves it as a JSON API over HTTP.

One binary, two modes:

- **`mail-review serve`**, the [Tracon](https://github.com/cosmicspork/tracon) plugin contract v1. The node lends each call its login and verifies who asked; the node's approval card is the review step for a draft;
- **a CLI**, reading its accounts from `~/.config/mail-review/config.toml` (or `$XDG_CONFIG_HOME/mail-review/config.toml`).

## Status

**Reads and drafts over IMAP and proton-local-api.** `status`, `folders`, `search`, `read`, `thread` and `draft_save` work against any IMAP server and any proton-local-api service.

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

What the reads promise (as IMAP does them; see [Over proton-local-api](#over-proton-local-api) for where that adapter differs):

- **Nothing is marked read.** Folders are opened with `EXAMINE` (read-only) and bodies fetched with `BODY.PEEK[]`, so no flag changes.
- **Ids are opaque.** A message id names the folder, its UIDVALIDITY and the message's UID, encoded together; pass it back as given. When the message has moved or the folder was rebuilt, `read` and `thread` say "message no longer at this id" rather than guess.
- **Search is paged by cursor.** Rows come newest first (by arrival in the folder), at most 50 a page (20 unless asked). A page holds `total`, the number that match, and `next_cursor` while more remain; pass it back as `cursor` with the same conditions. A cursor from another search, or from before the folder was rebuilt, is refused.
- **Bodies are text.** HTML is converted (links kept as numbered footnotes, tables read a cell at a time with no borders or padding), and a body is cut at 64 KiB of text with a marker saying where. Attachments are listed by name, type and size and never fetched. A message over 64 MiB is read by its header only.
- **Threads say how they were found.** With the server's `THREAD=REFERENCES` the conversation is the server's; without it, it is derived from the Message-ID, In-Reply-To and References fields. Either way it is looked for in the folder of the message asked about, and `method` says which. At most the 50 newest messages are returned; `omitted` counts the rest.

What `draft_save` promises:

- **It never sends.** There is no SMTP, and no other way to send, anywhere in mail-review. A draft is saved for a person to open, finish and send from their own mail client.
- **Every call is a card.** The tool is consequential: the node asks the operator about every call, and refuses one without an approval. The card shows the recipients, subject and body field by field (and, for a replace, the old draft's values beside them), and the operator can edit any of the four before allowing it.
- **Saved once.** The node records the outcome under the call's `operation_id`, so a repeat returns it rather than saving again. The plugin also mints the draft's Message-ID from the approval, and looks for it before appending, so the same approved call dispatched twice finds the draft it saved instead of making a second.
- **Stale, not guessed.** For a replace, the card's token is the old draft's version (for IMAP, its folder's UIDVALIDITY, its UID and when it arrived). If the draft changed or went away since the card was shown, as when a person edited it in their mail client, nothing is saved and the call is refused as stale; call again for a fresh card. A new draft replaces nothing, so nothing it depends on can go stale; its token says only that.
- **Plain text, To and Cc.** Bodies are `text/plain; charset=utf-8` (7bit when they can be, quoted-printable otherwise), non-ASCII names and subjects are RFC 2047 encoded, and there is no Bcc, HTML or attachment. `in_reply_to` threads the draft under that message with `In-Reply-To` and `References`.
- **Over IMAP:** the draft is appended to the folder the server marks `\Drafts` (SPECIAL-USE), or the account's `drafts_folder`, flagged `\Draft` and `\Seen`. Its id comes from the server's APPENDUID, or else by searching for its Message-ID. A replace saves the new draft first, then removes exactly the old one with `UID STORE` and `UID EXPUNGE`; that needs UIDPLUS, so on a server without it a replace is refused rather than risk a plain `EXPUNGE` removing other messages marked deleted. Only a message in the drafts folder can be replaced.

## Over proton-local-api

The same tools answer in the same shapes; where the service does something differently, the answer's `method` (or `scope`) says so.

- **Folders are the service's labels:** its system folders, your folders (a nested one by its path, `Work/Clients`) and your labels. A role is given to the system folders. `search` takes a name as `folders` lists it, or its id; `INBOX` in any case is the inbox.
- **Search is the service's message list,** answered from its local index once that is built. `text` matches the subject, sender and recipients only, never bodies, which Proton stores encrypted; `since` and `before` are UTC days. Pages are by position, so mail that arrives or leaves between pages can shift a row across a page boundary.
- **A message is read decrypted** by the service, which never marks it read. The text part is used when there is one, else the HTML converted here, and the body is cut at 64 KiB as for IMAP. Attachments are listed from the service's list and never fetched.
- **A thread is Proton's own conversation,** with every message in it whatever folder it is in, at most the 50 newest with bodies.
- **Ids are opaque** and tell the two adapters apart: an IMAP id given to a proton-local-api account (or the other way round) is refused, saying whose it is.
- **Drafts go through the service's drafts routes.** A new draft is created from the account's own address (as the service's status reports it); with `in_reply_to`, Proton threads it under that message. A replace updates the draft in place, so it keeps its id; Proton threads a draft only when it is created, so `in_reply_to` does not change a replaced one. The card's token is a digest of everything a person could change in the draft, as the service gives no last-modified time; if it changed since the card, nothing is saved and the call is refused as stale. The service takes no Message-ID for a draft, so a second dispatch of one approved call is recognised by finding a draft that already holds exactly what it saves.
- **The service must allow writes** (it saves only when started with `--allow-writes`), and saving uses the `mail-write` login, never the read token. When the service has a separate write token, the read token is refused on its write routes; when it has none, bind the same token to both.
- **Sealed is not an error in the call.** While the service is sealed or logged out it answers `423`, and the tools say so in words: nothing is wrong with the call, the operator has to unseal (or log in) the service first. `status` never fails on it and reports the service's state (`unsealed`, `sealed`, `logged_out`, `awaiting_2fa`). Under Tracon, the first such answer after the plugin starts, and then at most one notice an hour, is pushed to the operator through the node's `notify`; a notice that cannot be sent never fails the call. Standalone, nothing is pushed.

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
drafts_folder = "Drafts"  # optional: where drafts are saved; the folder marked \Drafts unless given

[accounts.other]
adapter = "proton-local-api"
base_url = "http://127.0.0.1:8080"
```

The login comes with each call. Under Tracon a call naming `account = "A"` is lent the channel's `mail-A` binding (fields `USERNAME` and `PASSWORD` for IMAP, `TOKEN` for proton-local-api), or `mail` when it names none. An approved `draft_save` is also lent `mail-write-A` (or `mail-write`), which is never lent to anything else. So no account may be named `write` or `write-...`. An IMAP account saves drafts with its `mail-A` login, as the server takes one login for both; `mail-write-A` holds the proton-local-api adapter's write token (field `TOKEN`), and IMAP neither needs nor reads it. A proton-local-api account's `base_url` is where the service's data API listens over TCP; every request but its health check carries the token as `Authorization: Bearer`, and no proxy from the environment is used. When the IMAP login is an address, the draft's `From` is set to it and its Message-ID is minted on its domain (otherwise on `mail-review.invalid`, a reserved name).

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

Each command answers in JSON. The CLI only reads: saving a draft is done through `serve`, where the node's card is the review step. An account's login is read from `MAIL_REVIEW_<ACCOUNT>_USERNAME` and `MAIL_REVIEW_<ACCOUNT>_PASSWORD` (IMAP) or `MAIL_REVIEW_<ACCOUNT>_TOKEN` (proton-local-api), the account name upper-cased with anything but letters and digits as `_` (so `work-imap` reads `MAIL_REVIEW_WORK_IMAP_PASSWORD`). `--account` picks an account other than the default, and `--config` (or `MAIL_REVIEW_CONFIG`) another configuration file. Reading the login from the OS keyring may come later.

## Development

`cargo test` runs everything that needs no server, including the proton-local-api adapter against a fake service on a local port. The IMAP integration tests run against a throwaway Dovecot in a container (podman or docker), and are skipped when `MAIL_REVIEW_IMAP_TEST` is not set:

```sh
eval "export $(tests/imap/dovecot.sh start | tr '\n' ' ')"
cargo test
tests/imap/dovecot.sh stop
```

CI does the same in the `rust` job.

## License

MIT
