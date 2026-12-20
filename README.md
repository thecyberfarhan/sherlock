# Sherlock

> Finds a username across hundreds of sites, with a way to tell a confident hit from a false
> positive — upstream had no way to do that at all.

![Python](https://img.shields.io/badge/-Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Fork](https://img.shields.io/badge/-fork-B4232C?style=flat-square)
![Upstream PR open](https://img.shields.io/badge/upstream%20PR-open-444?style=flat-square)

## At a glance

| | |
| --- | --- |
| **Kind** | Fork |
| **Status** | Active |
| **Language** | Python |
| **Requires** | Python 3.10+ |
| **License** | MIT |
| **Upstream** | sherlock-project/sherlock |
| **Scope** | Authorized testing only |
| **Skill area** | OSINT |

## Why

A username-checker tool is only as useful as its false-positive rate. Sherlock's own detection can
be fooled by a soft-404 page, a generic sign-in redirect, or a WAF challenge that still returns
200 — and it gave no way to tell a confident hit apart from one of those. This fork is built
around fixing exactly that, plus the export bugs that lost data silently.

## What this shows

- OSINT: judging whether a tool's detection logic is actually trustworthy, not just whether it
  runs. `--verify` below is a method for catching a detector's own false positives, demonstrated
  against a real site.
- Finding and fixing real data-loss bugs (the `{?}` wildcard and the `--csv`/`--xlsx` cases
  below), both reproduced before being fixed.
- Contributing upstream: the export fixes were accepted into Sherlock itself, shipped in
  [sherlock-project/sherlock#3331](https://github.com/sherlock-project/sherlock/pull/3331) (Dec 2026) from my
  [#3172](https://github.com/sherlock-project/sherlock/pull/3172).

## Requirements

- Python 3.10 or newer (upstream's CI covers 3.10 through 3.14)
- Installed as an editable package via `pyproject.toml` (`poetry-core` build backend)
- Tried on: Arch Linux, Kali Linux

## Install

This fork isn't on PyPI — that package name points to upstream — so install it from source.

### Arch Linux

```bash
sudo pacman -S --needed python python-pip git
git clone https://github.com/thecyberfarhan/sherlock.git
cd sherlock
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

### Kali Linux, Parrot OS

```bash
sudo apt update && sudo apt install -y python3 python3-pip python3-venv git
git clone https://github.com/thecyberfarhan/sherlock.git
cd sherlock
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

Check it worked:

```bash
sherlock --help
```

The virtual environment only needs activating in the shell you use it from. Run `deactivate`, or
open a new terminal, to leave it.

## Usage

### Check a username, with confidence flagged

```bash
sherlock --verify someusername
```

Re-checks every hit against a canary username; flags the ones that look like false positives.

### Recover from a slow or rate-limited run

```bash
sherlock --retry 2 someusername
```

Re-checks only the sites that came back `Unknown`, up to 2 more times.

### Export a structured report

```bash
sherlock --verify --export-json results.json someusername
sherlock --verify --markdown -o results.md someusername
```

### Check one or two specific sites

```bash
sherlock --site GitHub --site Reddit --verify someusername
```

For the full site list and the rest of the base tool's flags, see upstream's own README
(`docs/pyproject/README.md`) or the [project site](https://sherlock-project.github.io/).

## Options

The fork-added flags (everything else is unchanged from upstream — run `sherlock --help` for the
full list):

| Flag | What it does | Default |
| --- | --- | --- |
| `--verify` | Re-check every claimed hit against a canary username; mark low-confidence results | off |
| `--retry N` | Re-check only `Unknown` sites, up to N more times | `0` |
| `--export-json FILENAME` | Write a structured JSON report | off |
| `--markdown` | Write a `.md` table report, confidence flagged inline | off |

## Example output

Checking a real username against two sites, with `--verify`:

```text
$ sherlock --site GitHub --site Reddit --verify torvalds

[+] GitHub: https://www.github.com/torvalds
[+] Reddit: https://www.reddit.com/user/torvalds
[*] Verifying 2 claimed result(s) against a canary username...
[!] Reddit: likely false positive (a random, unregistered username also came back "claimed" here)

[*] Search completed with 2 results
```

GitHub's detection held up. Reddit's didn't: a random, near-certainly-unregistered username also
came back `CLAIMED` there, so the real result is flagged instead of presented as confident.

A `--retry` run recovering from a dead proxy:

```text
$ sherlock --site GitHub --proxy http://dead-proxy:1 --retry 2 torvalds

[*] Checking username torvalds on:

[*] Retrying 1 site(s) that returned Unknown (attempt 1/2)...
[*] Checking username torvalds on:

[*] Retrying 1 site(s) that returned Unknown (attempt 2/2)...
```

A `--markdown` report, low confidence flagged inline:

```text
| Site | Status | URL |
| --- | --- | --- |
| GitHub | Claimed | [https://www.github.com/torvalds](https://www.github.com/torvalds) |
| Reddit | Claimed ⚠️ low confidence | [https://www.reddit.com/user/torvalds](https://www.reddit.com/user/torvalds) |
```

## How it works

Sherlock requests a profile URL per site and decides "claimed" from the status code, a redirect
target, or matching error text. `--verify` repeats that same check a second time against a
randomly generated username that is near-certainly unregistered; if the site reports *that*
username as claimed too, its detection can't actually distinguish a real account from a miss, so
the original result is downgraded to low confidence instead of presented as a confirmed hit. This
costs one extra request per site that claimed a hit, and none for sites that didn't, so the cost
scales with how many hits came back.

## Comparison

| | Upstream `sherlock-project/sherlock` | This fork |
| --- | --- | --- |
| Confidence on a hit | None — every claimed result is reported the same way, soft-404s included | `--verify` flags low-confidence results |
| A transient error (timeout, rate limit) | Reported `Unknown` and left there | `--retry N` re-checks only the `Unknown` sites |
| A run where every request fails | Prints "0 results", exit `0` — identical to a clean empty search | Explicit warning, exit `2` |
| `--output` + a `{?}` wildcard | Silently overwrites itself; only the last variant survives | Rejected up front with a clear error* |
| `--csv`/`--xlsx` + `--output`/`--folderoutput` | Ignored — always writes to the current directory | Honoured, same as every other export format* |
| Structured export | None | `--export-json` |
| Report format | `.txt`, `.csv`, `.xlsx` | Adds `--markdown` |

\* Accepted upstream: these two fixes shipped in Sherlock itself with [sherlock-project/sherlock#3331](https://github.com/sherlock-project/sherlock/pull/3331) (Dec 2026, from my [#3172](https://github.com/sherlock-project/sherlock/pull/3172)), so current upstream behaves the same on these two rows. The upstream column shows how it behaved before.

## What changed

### Fixed: `--output` silently lost results to a `{?}` wildcard

`--output path` is meant for a single username, but a `{?}` wildcard (`name{?}`) expands into
several usernames before the write loop runs. Upstream checked the argument count *before*
expansion, so `name{?}` looked like one username and was let through; each variant's result then
overwrote the last one's output file. The check now runs against the expanded list and refuses up
front with a clear error instead of silently losing data.

### Fixed: `--csv`/`--xlsx` ignored `--output` and `--folderoutput`

Both writers always wrote to the current directory regardless of what was asked for; the Excel
writer also ignored `--folderoutput`. Both now resolve through the same path logic as every other
export format, so requesting several formats together doesn't make them overwrite each other.

### Added: `--verify`, `--retry`, `--export-json`, `--markdown`

Described above. `--verify` runs once, after any retries, so a site that only succeeds on a retry
still gets verified.

### Changed: a total failure no longer looks like a clean empty search

If every request errors out (dead proxy, no network, aggressive rate limiting), Sherlock used to
print "Search completed with 0 results" and exit `0` — identical to a genuine clean search. A run
where every checked site comes back `Unknown` now prints an explicit warning and exits `2`, so a
script calling Sherlock can tell the two apart.

## Testing

Upstream's own test suite (`test_probes.py`, `test_manifest.py`, `test_unicode.py` and the rest in
`tests/`) runs unchanged; this fork doesn't touch detection logic, the site list, or proxy/Tor
support, so it doesn't add to that suite. The flags above were verified by hand against real
sites, shown in [Example output](#example-output).

## Limitations

- `--verify` roughly doubles the requests sent to sites that claimed a hit (none for sites that
  didn't), so a run with many hits takes longer.
- Verification only catches a detector that can't distinguish a real account from a random one on
  the *same* site; it says nothing about sites not checked.
- This fork doesn't touch detection logic, the site list, or proxy/Tor support — those are
  upstream's, unchanged.

## Responsible use

A username search is passive and touches only public profile URLs, but running it against someone
without reason to is still a privacy intrusion. Use it for your own accounts, consented research,
or an authorized engagement.

## Credits

Built on [sherlock-project/sherlock](https://github.com/sherlock-project/sherlock). The detection
logic, site list, and base CLI are upstream's; the confidence check, retry logic, and export
formats above are this fork's.

## License

MIT. See [LICENSE](LICENSE).
