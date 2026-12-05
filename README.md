# How many 1024-bit DKIM keys are left? A December 2026 census

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24826883.svg)](https://doi.org/10.5281/zenodo.24826883) [![Check your domain](https://img.shields.io/badge/check%20your%20domain-superduperai.co-2ea44f)](https://superduperai.co/tools/email-check/) [![Blog post](https://img.shields.io/badge/blog-the%20census%20in%203%20minutes-blue)](https://superduperai.co/blog/dkim-census-2026/)

**SuperDuperAI Corp. (a public benefit corporation), USA** · Rustam Salavatov · December 2026 · [paper (PDF)](paper/main.pdf)

## In one paragraph

Every big email sender proves its messages are genuine with DKIM: a cryptographic signature
checked against a public key the domain publishes in DNS. On 4 December 2026 we read those keys
for the [Tranco](https://tranco-list.eu) top million websites and found them on 389,328 domains.
For 55.9% of those, the weakest key is 1024-bit RSA or shorter, the minimum RFC 8301 has allowed
since 2018 (verifiers must treat anything shorter as invalid). Popular sites are worse, not better: 74.4% of the top 10,000 and 81.4% of the top
1,000; popular sites use more email senders and so publish more keys. A third of DKIM domains
(33.2%) publish a 1024-bit key next to a 2048-bit one; some of those are active (Microsoft 365
rotates between two selectors), some are leftovers that still verify mail.

Many domains publish the *same* key. Three provider keys, all 1024-bit, are each shared by more
than 20,000 domains: Mailchimp's legacy `mandrill` record (27,153), Mailchimp's `k1` (23,851) and
Brevo's `mail` record (20,848), 62,700 distinct domains in all. Shared provider keys were
measured before (Tatang et al. 2021, Wang et al. 2022); these ones are still there. Breaking one 1024-bit key is no longer a job only for a state:
after the GPU factoring records of September 2026 (RSA-260, RSA-896) it comes to roughly $17–32M of
rented GPU time (about 900–1,050 GPU-years; $46–177M on CPUs). It is paid once and then forges mail that passes DKIM and DMARC for every
domain that publishes it.

Two smaller findings. 380 domains still publish keys of 512 bits or fewer, which anyone can
factor for about a hundred dollars of cloud time, though some big receivers refuse such keys. And 99 domains, three
of them in the top 5,000, publish keys made by the 2008 Debian OpenSSL bug: their private keys
are publicly known, so their DKIM signatures can be forged today. Their owners are told before this is published.

The fix is cheap: rotate to 2048 bits and delete old keys from DNS.

## Quickstart

```bash
# 1. Is your own domain fine? Public DNS only, nothing is sent to us.
uv run skills/mail-auth-check/scripts/mail_check.py example.com
# 2. The headline numbers behind the paper (aggregates, no domain names)
python3 -c "import json; print(json.load(open('data/numbers.json'))['by_bucket']['all'])"
# 3. Known-answer tests: planted shared prime for batch GCD, key parser, size classes
uv run --with pytest --with cryptography --with gmpy2 --with dnspython pytest -q tests
# 4. Build the paper
cd paper && tectonic main.tex
```

The same check runs in the browser, with no install: `site/check/index.html`.

## Is RSA broken? No.

Nothing here breaks RSA. The weak spot is key management: providers often sign for all
their customers with one key, and the two ways of publishing it age differently:

- **Copied TXT record.** Mandrill (Mailchimp's transactional service) used to give every
  customer the same `mandrill._domainkey` record holding its own 1024-bit key. Mandrill now uses
  `mte1`/`mte2` (shared too, but 2048-bit), yet the old record stays in customers' DNS and
  receivers still accept it. Only each customer can remove it.
- **Brevo** (ex-Sendinblue) works the same way: customers copy one `mail._domainkey` TXT
  record holding Brevo's 1024-bit key.
- **CNAME to the provider.** Mailchimp's `k1` selector points every customer at one 1024-bit key
  on `dkim.mcsv.net`. Here one change by Mailchimp would fix every domain at once.

If 1024-bit RSA becomes affordable to break, a key like this is the obvious first target: one
factorisation, tens of thousands of domains, among them some of the largest brands on the web. The key is already public.

**What to do:** if your DNS has `mandrill._domainkey`, delete it. Move every DKIM key to 2048
bits and remove selectors you no longer sign with. Providers: rotate shared 1024-bit keys you
host.

## What we did not do

No key was factored, no email was sent, nothing was probed but public DNS records, the same
lookups a receiving mail server makes. We publish aggregates and provider names only; the
list of individual domains is not released.

## Why now

In November 2026 Google DeepMind reported AI-assisted results on 1024-bit RSA, and Anthropic
reported theoretical results on the lattice problems under ML-KEM and ML-DSA. None of it factors
an RSA key. The nearest
result is Google DeepMind's theoretical *Fan Factories* working paper (Nov 2026): after a large
shared precomputation, its leading-order estimate puts each further 1024-bit key at about 1/58 of
a normal factorisation. Methods like this, and the older factorisation factory, pay off only
against large populations of same-size keys, like DKIM's.

## Check your own domain

```bash
uv run skills/mail-auth-check/scripts/mail_check.py example.com
```

Google Workspace keys are made at <https://admin.google.com/ac/apps/gmail/authenticateemail> (2048 bits, then publish, then Start authentication).

Reads public DNS only: DKIM key sizes, the shared provider keys above, SPF and DMARC, with the
change to make. It is also a Claude Code skill: `/plugin marketplace add <this repo>`, then
`/plugin install mail-auth-check@superduperai`; or `npx skills add <this repo>` for other agents.

## Reproduce

```bash
# needs a recursive resolver you run yourself (we used unbound); do not point this at a public resolver
uv run scan.py --tranco top-1m.csv --limit 10000 --ns 127.0.0.1 --no-shortcut --out scan.jsonl
python3 analyze.py scan.jsonl > analysis.json
uv run batchgcd.py --selftest && uv run batchgcd.py scan.jsonl
uv run figures.py analysis.json paper/
```

| File | What it does |
|---|---|
| `scan.py` | async DNS: 55 selectors + wildcard probe + DMARC per domain |
| `selectors.txt` | the selector list (lower bound: custom selectors cannot be enumerated) |
| `analyze.py` | key sizes by rank, provider, TLD; shared moduli; DMARC by key size |
| `batchgcd.py` | Bernstein product/remainder tree; `--selftest` plants a shared prime |
| `mxns.py` | MX and NS of DKIM domains (mail and DNS provider) |
| `figures.py` | paper figures |

Code: MIT ([LICENSE](LICENSE)). Paper and aggregate data (`data/numbers.json`, `press/*.csv`):
CC BY 4.0 ([LICENSE-DATA.md](LICENSE-DATA.md)). How to cite: [CITATION.cff](CITATION.cff), DOI [10.5281/zenodo.24826883](https://doi.org/10.5281/zenodo.24826883).
The paper and this repository were produced with AI agents (Claude, Anthropic) under the author's
direction; every number comes from the released code and data.

## Contact

info@superduperai.co. We wrote to the providers' security teams before publishing.
