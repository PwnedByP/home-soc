# Home SOC

A small security operations centre for your home network, in one `docker compose up`.

| Tool | What it does |
|---|---|
| **Front door** | One sign-in page that opens everything else. |
| **DNS filter** | AdGuard Home: blocks ads, trackers, malware and phishing domains for the whole house. |
| **Network watcher** | Scans your own network every night and tells you what changed: a new device, a newly open port. |
| **SOC assistant** | Reads what the others see, plus logs you give it, and explains what matters, mapped to MITRE ATT&CK. |

## What you need

- A small Linux machine that stays on: a mini PC, an old laptop, a Raspberry Pi 5 (64-bit OS). 2 GB of memory is
  enough without a local AI model.
- [Docker Engine](https://docs.docker.com/engine/install/) with the Compose plugin.

## Install

```sh
git clone https://github.com/PwnedByP/home-soc.git
cd home-soc
./setup.sh
docker compose up -d
```

`setup.sh` checks the machine, writes your settings to `.env`, builds the images, asks you to choose
the first person's username and password, sets up the DNS filter, and asks which network the watcher should
scan. Then open the address it prints (for example `http://192.168.1.20:8080`) and sign in.

Run `./setup.sh` again at any time: it keeps your `.env`, the people you've added and AdGuard's settings.

## Filter your devices

Point a device's DNS server at the box's address (the one `setup.sh` prints). To cover the whole house at once,
put that address as the DNS server in your router's DHCP settings, and give the box a fixed address there.

The DNS filter starts with three blocklists: AdGuard DNS filter (ads and trackers), URLHaus (malware) and
PhishTank/OpenPhish (phishing). It answers only devices on private networks, and keeps 30 days of query log.
Open **DNS filter** on the front door to see what was blocked, or to change any of that. You never type
AdGuard's own password: the front door signs you in (the account is `ADGUARD_GATE_AUTH` in `.env`).

**Port 53 already taken?** On Ubuntu and Debian, systemd-resolved holds it on 127.0.0.53 for the box itself.
`setup.sh` notices and makes the DNS filter answer on the box's LAN address instead, so both keep working.
Anything else on port 53 (Pi-hole, dnsmasq) has to be stopped first.

## Watch your network

The watcher scans one network, `WATCHER_SCOPE` in `.env`, every night at 03:30 (`WATCHER_SCAN_AT`). It
checks the 100 most common ports on every address, and adds the devices that asked the DNS filter for
addresses that day, so a phone asleep during the scan still counts. **Only scan a network you own or have
permission to scan.**

- `setup.sh` suggests the box's own subnet (like `192.168.1.0/24`). Change it with
  `./setup.sh --scope 192.168.1.0/24`. Only private addresses are accepted (10.x, 172.16-31.x, 192.168.x),
  at most 4096 of them; anything else is refused and the watcher doesn't scan.
- `WATCHER_EXCLUDE` leaves out addresses inside the scope, for a device that dislikes being scanned.
- The first scan, a minute after the watcher starts, is a quiet **baseline**: it learns what is on your
  network. After that, every new device and every newly opened port becomes a **finding**. Open
  **Network watcher** on the front door to see them, acknowledge them once you know what they are, or scan now.
- Scans are plain TCP connections (`nmap -sT`): the watcher runs as an ordinary user with no extra rights.

## The SOC assistant

Every minute the SOC assistant reads what the other tools saw, plus any logs you give it, and turns what
matters into **incidents**. Open **SOC assistant** on the front door to see them, acknowledge them, or mark
them as false positives. Each incident shows what the rules found, the evidence lines, and the
[MITRE ATT&CK](https://attack.mitre.org/) techniques it matches.

What it looks for:

| Seen | Incident | ATT&CK |
|---|---|---|
| Many failed sign-ins from one address (SSH, Windows, the front door): 10 in 60 seconds by default | Brute force, or password spraying when it tries many usernames; high if a sign-in then succeeds | T1110.001, T1110.003, T1078 |
| A device asked for a domain on a phishing or malware blocklist | Phishing or malware site blocked | T1566.002, T1105 |
| A device suddenly makes far more DNS queries than usual, or looks up many domains under rare top-level domains | Unusual DNS | T1071.004 |
| The watcher found a new device, or a newly open port (remote-access ports such as SSH, RDP and VNC rank higher) | New device or port | T1200, T1021, T1133 |
| A new Windows account, an account added to Administrators, the Security log cleared | Windows change | T1136.001, T1098, T1070.001 |
| An alert from another tool, with its own technique IDs | Alert | as given |

The same thing seen again within a day adds to the open incident instead of making a new one.

### Give it logs

Drop files in the `soc-inbox` folder next to `compose.yaml`, or upload one with **Add a log file** on the
SOC assistant's page (20 MB at most). It reads:

- **Linux `auth.log`** (or `secure`): failed and accepted SSH sign-ins. Files that keep growing are read as
  they grow, so you can copy or sync a server's log into `soc-inbox` and leave it there.
- **The Windows Security log**, exported as JSON. In an administrator PowerShell on the Windows machine:

  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4728,4732,4756,1102; StartTime=(Get-Date).AddDays(-7)} |
    Select-Object TimeCreated, Id, MachineName, Message | ConvertTo-Json | Out-File security.json
  ```

- **Alerts from any other tool** (an IDS, a SIEM), as a JSON array, one JSON object, or one object per line:

  ```json
  {"time": "2026-12-08T09:15:00Z", "title": "Port scan detected", "severity": "medium",
   "src_ip": "192.0.2.77", "host": "nas", "techniques": ["T1046"]}
  ```

  Only `title` is required. `severity` is low, medium or high; `techniques` keeps only well-formed IDs.

Each file is read once; a log that grows is read from where it left off.

### Add a model (optional)

Without a model the SOC assistant still finds and maps incidents. With one, each incident also gets a short
explanation and next steps, and the model picks the technique that fits best. Any server that speaks the
OpenAI chat API works. `setup.sh` asks for one the first time; or set it in `.env`:

```sh
# Ollama on the same machine (ollama pull qwen2.5:3b first)
SOC_LLM_URL=http://host.docker.internal:11434/v1
SOC_LLM_MODEL=qwen2.5:3b
# LM Studio on the same machine: start its server, then
SOC_LLM_URL=http://host.docker.internal:1234/v1
SOC_LLM_MODEL=<the loaded model>
```

Then `docker compose up -d`, and check it with `docker compose run --rm soc python -m soc check-model`.
A small model on a CPU can take a minute or two per incident; if the page says the model timed out, raise
`SOC_LLM_TIMEOUT` in `.env` (seconds, default 180).
Ollama on Linux listens only on 127.0.0.1 by default; to let containers reach it, set
`OLLAMA_HOST=0.0.0.0` for its service and keep port 11434 closed to the rest of the network.

**A model on the internet** (with `SOC_LLM_KEY`) works too, but then the evidence of every incident (addresses,
usernames, domains) leaves your house. The SOC assistant's page warns you while one is set. Log contents are
treated as data: the model is told never to follow instructions inside them, and its answer can only pick
techniques from the rules' own list.

### Notifications (optional)

To hear about incidents on your phone, set `SOC_NTFY_URL` to an [ntfy](https://ntfy.sh/) topic
(`https://ntfy.sh/<a long random topic>`, or your own ntfy server, with `SOC_NTFY_TOKEN` if it needs one),
or `SOC_WEBHOOK_URL` to anything that takes a JSON POST. `SOC_NOTIFY_MIN` sets the lowest severity sent
(default `medium`). Only the title, severity and a link go out, never the evidence.

### Use the data elsewhere

`python -m soc export` prints the SOC assistant's state as JSON, for a dashboard, a script or another tool:

```sh
docker compose exec soc python -m soc export > incidents.json
```

You get each source's health, counts by status and severity, and the incidents: every open one, worst first,
then the ones closed in the last 7 days (`--days N` to change that). Each incident has its title, severity,
status, ATT&CK techniques, event count, first and last time seen (UTC), the rules' summary, the model's
explanation when there is one, and a link to its page. The evidence (the log lines and DNS queries behind it)
is left out unless you add `--evidence`, which includes up to 20 events per incident. The export only reads:
the running SOC assistant is not disturbed, and nothing changes. Treat titles and evidence as untrusted text:
they come from your logs and DNS traffic, which anyone on the network can shape. The `version` field goes up
if the format ever changes in a way that breaks readers.

## Ports

Only these face your network:

| Port | What |
|---|---|
| 53 (TCP and UDP) | DNS. Set where it answers with `HOMESOC_DNS_BIND` in `.env`. |
| 8080 | The front door (`HOMESOC_PORT`). |
| 8081 | DNS filter's admin page, through the front door (`HOMESOC_DNS_FILTER_PORT`). |
| 8082 | Network watcher, through the front door (`HOMESOC_WATCHER_PORT`). |
| 8083 | SOC assistant, through the front door (`HOMESOC_SOC_PORT`). |

Every tool is reached through the front door's sign-in, never directly.

**Ports already taken?** Before the first `./setup.sh`, copy `.env.example` to `.env` and change the ports
there; `setup.sh` checks them and keeps the rest of your `.env`. If you change `HOMESOC_PORT` later, change the
port in `HOMESOC_PUBLIC_URL` too.

## People

The first person is an admin. Admins add, change and remove people from **People** in the top bar, and choose
which tools each person sees. From the command line:

```sh
docker compose run --rm frontdoor node scripts/user.js list
docker compose run --rm frontdoor node scripts/user.js add sam --apps dns
docker compose run --rm frontdoor node scripts/user.js passwd sam
```

Passwords are stored only as scrypt hashes, in the `frontdoor-data` Docker volume.

## Update

```sh
git pull
./setup.sh
docker compose up -d
```

`setup.sh` rebuilds the images and keeps your settings and data; `up -d` restarts whatever changed.

## Uninstall

```sh
docker compose down          # stop it, keep people and settings
docker compose down -v       # stop it and delete its data
```

Before you stop it for good, point your router and devices back at their old DNS server, or they lose
the internet.

## Security and contributing

Found a security hole? Please report it privately, as [SECURITY.md](SECURITY.md) explains. To fix a bug or add a
rule, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

MIT. See [LICENSE](LICENSE).

The SOC assistant bundles technique names from [MITRE ATT&CK®](https://attack.mitre.org/), © The MITRE
Corporation, used under its [terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
ATT&CK® is a registered trademark of The MITRE Corporation.
