# Sherlock (fork)

![Python](https://img.shields.io/badge/-Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Fork](https://img.shields.io/badge/-fork-B4232C?style=flat-square)
![Upstream PR open](https://img.shields.io/badge/upstream%20PR-open-444?style=flat-square)

This is a fork of [sherlock-project/sherlock](https://github.com/sherlock-project/sherlock) with a few
additions on top of upstream, built around one idea: a username-checker tool is only as useful as its
false-positive rate, and Sherlock didn't give you any way to tell a confident hit from a shaky one, or
recover from a site that was just slow to answer.

For the base tool's own usage and the full site list, see upstream's README
(`docs/pyproject/README.md`) or the [project site](https://sherlock-project.github.io/).

## Install

This fork isn't on PyPI (that name points to upstream), so install it from source. It's a plain
`poetry-core` package, so `pip install -e .` works once you have Python, pip and git.

### Arch Linux

```bash
sudo pacman -S --needed python python-pip git
git clone https://github.com/thecyberfarhan/sherlock.git
cd sherlock
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

### Kali Linux, Parrot OS (same steps, both Debian-based)

```bash
sudo apt update && sudo apt install -y python3 python3-pip python3-venv git
git clone https://github.com/thecyberfarhan/sherlock.git
cd sherlock
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

Then, on any of the above:

```bash
sherlock --help
```

The virtual environment (`.venv`) only needs activating in the shell you're using it from --
`deactivate`, or just open a new terminal, to leave it.

## This fork vs. upstream

| | Upstream `sherlock-project/sherlock` | This fork |
| --- | --- | --- |
| Confidence on a hit | None — every `CLAIMED` result is reported the same way, soft-404s included | `--verify`: re-checks every hit against a canary username, flags low-confidence results |
| A transient error (timeout, rate limit) | Reported `Unknown` and left there | `--retry N`: re-checks only the `Unknown` sites, up to N times |
| A run where every request fails | Prints `Search completed with 0 results`, exit `0` — identical to a clean empty search | Explicit warning, exit `2` |
| `--output` + a `{?}` wildcard | Silently overwrites itself, only the last variant survives¹ | Rejected up front with a clear error¹ |
| `--csv` / `--xlsx` + `--output`/`--folderoutput` | Ignored — always writes to the current directory¹ | Honored, same as every other export format¹ |
| Structured export | None | `--export-json FILENAME` |
| Report format | `.txt`, `.csv`, `.xlsx` | Adds `--markdown` (a `.md` table, confidence flagged inline) |

¹ Also submitted upstream as [sherlock-project/sherlock#3172](https://github.com/sherlock-project/sherlock/pull/3172) — if/when that's merged, those two rows stop being a difference.

## What's different from upstream, in detail

### `--verify`: tells you which hits are actually trustworthy

Sherlock decides "claimed" by status code, redirect URL, or an error-message match. All three can be
fooled by a site that doesn't 404 cleanly — a soft-404 page, a generic "sign in" redirect, a WAF
challenge page that still returns 200. Reddit is a well-known example: it has repeatedly been reported
(see upstream issues about Reddit/soft-404-style false positives) as claiming usernames that don't
actually exist.

`--verify` re-checks every `CLAIMED` result a second time against a random, newly-generated,
near-certainly-unregistered username (`sherlock-canary-<hex>`). If the site also reports *that* username
as claimed, the original result is marked low-confidence instead of being presented as a confident hit.

This isn't theoretical — running it against a real username turned up exactly this case:

```
$ sherlock --site GitHub --site Reddit --verify torvalds

[+] GitHub: https://www.github.com/torvalds
[+] Reddit: https://www.reddit.com/user/torvalds
[*] Verifying 2 claimed result(s) against a canary username...
[!] Reddit: likely false positive (a random, unregistered username also came back "claimed" here)

[*] Search completed with 2 results
```

GitHub's detection held up; Reddit's didn't. Low-confidence results are flagged in the console output,
tagged in `--export-json`, and get their own column in `--csv`/`--xlsx`. It roughly doubles the requests
sent to sites that claimed a hit, and sends none to sites that didn't, so the cost scales with how many
hits you actually got.

### A silent, total failure no longer looks identical to "nothing found"

If every single request errors out — dead proxy, no network, aggressive rate limiting — Sherlock
previously still printed `Search completed with 0 results` and exited `0`, indistinguishable from a
genuine clean search. Now a run where every checked site came back `UNKNOWN` prints an explicit warning
and exits with status `2`, so a script calling Sherlock can tell "found nothing" apart from "nothing
actually got checked."

### `--output` no longer loses results to a `{?}` wildcard expansion

`--output path` is meant for a single username, but a `{?}` wildcard (e.g. `name{?}`) silently expands
into several usernames before the loop that writes results runs. Upstream checked
`len(args.username)` — the *pre-expansion* argument count — so `name{?}` looked like "one username" and
was allowed through, and each variant's result then overwrote the last one's `--output` file in turn,
losing all but the final variant. The check now runs against the expanded username list, and the CLI
exits with a clear message instead of silently losing data.

### `--csv` / `--xlsx` actually honour `--output` and `--folderoutput`

Upstream's CSV and Excel writers ignored `--output` entirely and always wrote to the current directory;
the Excel writer also ignored `--folderoutput`. Both now resolve through the same path logic as every
other export format, sharing `--output`'s directory and base name (with their own extension) so multiple
formats requested together don't collide and overwrite each other.

### `--export-json FILENAME`

A structured, one-record-per-site JSON export (username, site, status, confidence, URLs, HTTP status,
query time, context) for anyone piping Sherlock's results into another tool instead of parsing text.

### `--retry N`: recovers from a site that was just slow

A site that times out, hits a connection error, or gets rate-limited during the run is marked `Unknown`
and stays that way, even though the real answer is "we don't know yet," not "no match." `--retry N`
re-checks only the sites still `Unknown` after the first pass, up to N more times, and leaves every site
that already got a real answer (`Claimed`/`Available`/`Illegal`/`WAF`) alone. Combined with `--verify`,
a site that only succeeds on a retry still gets verified — the verification pass runs once at the end,
after retries, not before them.

```
$ sherlock --site GitHub --proxy http://dead-proxy:1 --retry 2 torvalds

[*] Checking username torvalds on:

[*] Retrying 1 site(s) that returned Unknown (attempt 1/2)...
[*] Checking username torvalds on:

[*] Retrying 1 site(s) that returned Unknown (attempt 2/2)...
```

### `--markdown`: a report you can paste straight into an issue or a doc

A `.md` table report (site / status / URL), resolved through the same `--output`/`--folderoutput` logic
as every other format. Low-confidence results (from `--verify`) are flagged inline:

```
| Site | Status | URL |
| --- | --- | --- |
| GitHub | Claimed | [https://www.github.com/torvalds](https://www.github.com/torvalds) |
| Reddit | Claimed ⚠️ low confidence | [https://www.reddit.com/user/torvalds](https://www.reddit.com/user/torvalds) |
```

## Everything else

Detection logic, the site list, proxy/Tor support, and the rest of the CLI are unchanged from upstream.
