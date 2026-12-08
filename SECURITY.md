# Security

Home SOC guards a home network, so a hole in it matters. Thank you for looking.

## Reporting a vulnerability

Please report it privately: open the repository's **Security** tab and choose **Report a vulnerability**.
Don't open a public issue for it. Say what you found, how to reproduce it, and what someone could do with it.
You'll get an answer as soon as possible, and credit in the release notes if you'd like it.

Only the latest release gets fixes.

## What counts

Anything that breaks one of these promises:

- **One way in.** Every tool is reached through the front door's sign-in. Reaching AdGuard, the watcher or the
  SOC assistant without signing in, or signing in as someone else, is a vulnerability.
- **Only your own network is scanned.** The watcher refuses public addresses and scopes over 4096 addresses.
  Getting it to scan anything else is a vulnerability.
- **Logs are data.** A log line, a domain name or an uploaded file that runs code, changes an incident's status, or
  makes the model do something other than describe it is a vulnerability.
- **Secrets stay in `.env`.** Passwords are stored only as scrypt hashes; gate keys and AdGuard's password never
  reach a page, a log or a notification.

Not in scope: attacks that need a shell on the box or access to Docker already, denial of service from inside your
own network, and bugs in AdGuard Home itself (report those to
[AdGuard](https://github.com/AdguardTeam/AdGuardHome/security)).
