# DNS policy audit

[![CI](https://github.com/tziz0/dns-policy-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/tziz0/dns-policy-audit/actions/workflows/ci.yml)

Checks a DNS filtering policy before it goes live, so that a new block rule does
not break sign-in. Python, standard library only, offline.

A filtering profile grows to thousands of rules. Two things then go wrong
quietly: a broad new rule blocks something important, and old exceptions pile up
after the block they were for has gone. This tool looks for both.

## Example

The files in [`examples/`](examples) are made up. `after.json` adds a block on
`example.net`. The sign-in host has its own exception. The certificate-status host
was forgotten:

```console
$ python3 dns_policy_audit.py replay examples/before.json examples/after.json \
    examples/queries.csv --protected examples/protected.txt
   allow -> block    ocsp.example.net (6 queries, example.net)
   allow -> block    stats.example.com (5 queries, stats.example.com)
2 of 10 logged hosts change verdict
ERROR      protected host ocsp.example.net is blocked by example.net
$ echo $?
1
```

It exits 1 on an error, so it can stop a script or a CI job.

## Commands

| Command | What it does |
|---|---|
| `check PROFILE` | Broken or repeated rules, the 10,000-rule limit, rules a parent already covers |
| `check PROFILE --blocklist FILE` | Also finds allow rules that nothing needs any more |
| `replay BEFORE AFTER LOG` | Which hosts in a query log would change verdict |
| `log LOG` | Counts by action, and a warning if the export has no blocked queries |

`--protected FILE` lists hosts that must never be blocked. It works with `check`
and `replay`.

It reads [Control D](https://docs.controld.com/docs/custom-rules) profile exports
(JSON) and query log exports (CSV).

## How a verdict is decided

1. A custom rule for the exact host
2. The closest parent domain with a rule
3. The most specific matching wildcard
4. A rule for the top-level domain
5. Subscribed block lists, if you pass one with `--blocklist`
6. The profile's default action

## Limits

- It is a model of the provider's behaviour, not the provider. Check anything
  important with a real query.
- Country and network rules (`@CA`, `AS64500`) are counted but not evaluated: they
  depend on the resolved address.
- An allow rule is called obsolete based on the block list you supply. A stale list
  gives stale advice, so read the output before deleting rules.
- A log shows only what was visited. A host missing from it can still break.

## About this version

I keep a profile of about 8,500 rules for my own devices, and first checked it with
one-off scripts tied to my data. This is a clean rewrite of those ideas with made-up
example data. My real profile and logs are not in this repository.

Built with the help of AI coding assistants. MIT license.
