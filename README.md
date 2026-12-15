# mail-review

Mail for agents that reads, saves drafts, and **never sends**. Reads answer directly. Saving a draft is a write that runs only once a person has approved it, and the draft then waits in the account's drafts folder for that person to finish and send it themselves. mail-review has no code path that sends mail.

Each call reaches the mail server through a backend adapter and keeps nothing afterwards: no cache, no stored credential, no connection held between calls. Two adapters are planned:

- **IMAP**, for any IMAP server, over implicit TLS or STARTTLS;
- **proton-local-api**, for a proton-local-api HTTP service.

One binary, two modes:

- **`mail-review serve`**, the [Tracon](https://github.com/cosmicspork/tracon) plugin contract v1. The node lends each call its login and verifies who asked; the node's approval card is the review step for a draft;
- **a CLI**, reading its accounts from `~/.config/mail-review/config.toml` (or `$XDG_CONFIG_HOME/mail-review/config.toml`).

## Status

**Scaffold.** The plugin contract, the tool declarations and the account configuration are in place; the adapters are not. `status` reports the configured account and which login the call was lent, without reaching the server. Every other tool answers that it is not implemented yet. A `draft_save` call without an approval is refused, as it will be once it works.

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

## License

MIT
