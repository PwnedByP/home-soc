# Home SOC

A small security operations centre for your home network, in one `docker compose up`.

> **Work in progress.** Only the front door works so far. The DNS filter, the network watcher and the
> SOC assistant are added one at a time; until each one is, its card on the front door says it isn't answering.

| Tool | What it does | Status |
|---|---|---|
| **Front door** | One sign-in page that opens everything else. | ✅ works |
| **DNS filter** | AdGuard Home: blocks ads and known-bad domains for the whole house. | planned |
| **Network watcher** | Scans your own network on a schedule and reports what changed. | planned |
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

`setup.sh` checks the machine, writes your settings to `.env`, builds the front door and asks you to choose
the first person's username and password. Then open the address it prints (for example
`http://192.168.1.20:8080`) and sign in.

Run `./setup.sh` again at any time: it keeps your `.env` and the people you've added.

## Ports

Only these face your network:

| Port | What |
|---|---|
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

## Licence

MIT. See [LICENSE](LICENSE).
