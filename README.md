# Home SOC

A small security operations centre for your home network, in one `docker compose up`.

> **Work in progress.** The front door, the DNS filter and the network watcher work. The SOC assistant comes
> next; until then its card on the front door says it isn't answering.

| Tool | What it does | Status |
|---|---|---|
| **Front door** | One sign-in page that opens everything else. | ✅ works |
| **DNS filter** | AdGuard Home: blocks ads, trackers, malware and phishing domains for the whole house. | ✅ works |
| **Network watcher** | Scans your own network every night and tells you what changed: a new device, a newly open port. | ✅ works |
| **SOC assistant** | Reads what the others see, plus logs you give it, and explains what matters, mapped to MITRE ATT&CK. | planned |

## What you need

- A small Linux machine that stays on: a mini PC, an old laptop, a Raspberry Pi 5. 2 GB of memory is enough
  without a local AI model.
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

## Ports

Only these face your network:

| Port | What |
|---|---|
| 53 (TCP and UDP) | DNS. Set where it answers with `HOMESOC_DNS_BIND` in `.env`. |
| 8080 | The front door. Change it with `HOMESOC_PORT` in `.env`. |
| 8081 | DNS filter's admin page, through the front door. |
| 8082 | Network watcher, through the front door. |
| 8083 | SOC assistant, through the front door. |

Every tool is reached through the front door's sign-in, never directly.

## People

The first person is an admin. Admins add, change and remove people from **People** in the top bar, and choose
which tools each person sees. From the command line:

```sh
docker compose run --rm frontdoor node scripts/user.js list
docker compose run --rm frontdoor node scripts/user.js add sam --apps dns
docker compose run --rm frontdoor node scripts/user.js passwd sam
```

Passwords are stored only as scrypt hashes, in the `frontdoor-data` Docker volume.

## Uninstall

```sh
docker compose down          # stop it, keep people and settings
docker compose down -v       # stop it and delete its data
```

Before you stop it for good, point your router and devices back at their old DNS server, or they lose
the internet.

## Licence

MIT. See [LICENSE](LICENSE).
