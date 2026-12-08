# Contributing

Bug reports, fixes and new rules for the SOC assistant are welcome. For anything bigger, open an issue first so
we can agree on the shape before you write it.

## The ground rules

- **Plain and small.** The front door uses only Node's own modules, and the watcher and the SOC assistant only
  Python's standard library. A new dependency needs a very good reason.
- **Locked down by default.** Containers run as ordinary users, read-only, with every capability dropped. Keep it
  that way; say why in the pull request if something truly can't.
- **Written for someone with no security background.** Pages, setup messages and incident text say what happened
  and what to do in plain words.
- **Never scan a network you don't own.** Tests for the watcher use a throwaway Docker network
  (`watcher/tests/lab.sh`), never the network your machine is on.

## Running the tests

```sh
cd frontdoor && npm test
cd watcher && python -m unittest discover -s tests -t .
cd soc && python -m unittest discover -s tests -t .
```

The full check is what CI runs (`.github/workflows/test.yml`): `./setup.sh --yes`, `docker compose up -d --wait`,
then the two labs, which replay attacks against a test stack:

```sh
./setup.sh --yes --admin ci --public-url http://localhost:8080 | tee setup.log
docker compose up -d --wait
password="$(sed -n 's/^Password (shown only this once.*): //p' setup.log)"
bash watcher/tests/lab.sh ci "$password"
bash soc/tests/lab.sh ci "$password"
docker compose down -v && docker network rm homesoc-lab
```

## A new SOC rule

Rules live in `soc/soc/rules.py`. A rule reads events and returns findings with ATT&CK technique candidates; every
technique it names must be in `soc/soc/attack.json` (a test checks). Add a sample log under `soc/tests/samples/`
and a test that turns it into the incident you expect.

By contributing you agree your work is released under the [MIT licence](LICENSE).
