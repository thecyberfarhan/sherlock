# Sherlock (fork)

This is a fork of [sherlock-project/sherlock](https://github.com/sherlock-project/sherlock) with a few
additions on top of upstream, built around one idea: a username-checker tool is only as useful as its
false-positive rate, and Sherlock didn't give you any way to tell a confident hit from a shaky one.

For the base tool's own usage and the full site list, see upstream's README
(`docs/pyproject/README.md`) or the [project site](https://sherlock-project.github.io/).

## What's different from upstream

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

## Everything else

Detection logic, the site list, proxy/Tor support, and the rest of the CLI are unchanged from upstream.
