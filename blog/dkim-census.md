---
title: "After the RSA panic: the 1024-bit keys that still sign your email"
author: Rustam Salavatov, SuperDuperAI Corp. (a public benefit corporation), USA
date: 2026-12
---

**[Check your domain](https://superduperai.co/tools/email-check/)** · [Paper (PDF)](https://zenodo.org/records/24826883) · [Code and data on GitHub](https://github.com/SuperDuperAi/dkim-census-2026) · DOI [10.5281/zenodo.24826883](https://doi.org/10.5281/zenodo.24826883)

This week everyone asked whether AI had just broken RSA. It hasn't. Nothing published in
November or December factors a 1024-bit key. But the question sent us looking for the place
where old RSA keys still matter most, and the answer was email.

Every serious sender signs its mail with DKIM: a signature checked against a public key the
domain publishes in DNS. On 4 December 2026 we read those keys for the Tranco top million
websites. We found DKIM on 389,328 domains, and for 55.9% of them the weakest key is still
1024-bit RSA or shorter. Popular sites are worse: 74.4% of the top 10,000 and 81.4% of the top
1,000 (483 of those have DKIM). Big sites also publish about twice as many keys: 4.12 per domain in
the top 1,000, 2.19 below rank 100,000.

## One key, tens of thousands of domains

The bigger surprise is that many domains publish the same key. Three provider keys, all
1024-bit, are each shared by more than 20,000 domains:

- Mailchimp's old `mandrill` record, copied into 27,153 domains. Mandrill now signs with other
  keys, but the old record stays in customers' DNS and receivers still accept it.
- Mailchimp's `k1`, reached through a CNAME by 23,851 domains.
- Brevo's `mail` record, copied into 20,848 domains.

That is 62,700 domains in all, including 9 of the top 100 websites (`mandrill`) and 11 (`k1`).
We estimate that breaking one 1024-bit key in a month costs about $19M on rented data-centre GPUs,
or about $9M on gaming cards (details below). Whoever pays that once can sign mail that passes DKIM
and DMARC for every domain that publishes the key. Researchers reported shared keys years ago: Wang et al. found a Mailchimp group of
8,741 domains in 2015–2020 data. The three keys we found are each shared by more than 20,000.

Out of 228,034 distinct 1024-bit keys, those three cover 29% of every domain that still has a
1024-bit key. The next 97 together add 4%; almost all of the rest are one key per domain.

![Domains covered by the most-shared 1024-bit keys: three provider keys cover 29%](img/shared-keys-curve.png)

And these are not neglected domains. Half of those whose weakest key is 1024 bits enforce DMARC,
more than among domains with only 2048-bit keys, so mail signed with a broken shared key passes DMARC at those domains.

![DMARC policy by weakest key: 49% of 1024-bit domains enforce reject or quarantine](img/dmarc-by-key.png)

## What someone could do with a broken key

A valid DKIM signature is the check that tells a forgery from the real thing: mail filters use it, and
so do journalists, who verify leaked mail by its signature (that is how the 2016 Podesta emails were
confirmed). Whoever holds the private key passes that check. Five scenarios, all invented:

- **Elections.** Two days before a vote, a campaign's mail leaks: real messages mixed with fakes. The
  fakes carry valid signatures, so nobody can tell them apart before polling day.
- **Banking.** A finance clerk wires $25 million after an urgent, confidential request from the CFO,
  signed by the company's own domain.
- **Markets.** A drugmaker's real domain sends newsrooms a signed press release: insulin is free from
  today. The story runs, and the stock falls before the denial.
- **Journalism.** A reporter is "proven" to have taken a bribe by an email from her own newsroom's domain.
- **Everyone.** Every customer of an exchange gets "move your funds to the new wallet" from the
  exchange's real address, all at once.

Each of these has happened with other tools: hacked accounts, look-alike domains, deepfakes. With a
broken key the fake passes the signature check, the one check that catches it. It also works
backwards: once a key is broken, a real email signed with it can be dismissed as fake. None of this
has happened with a factored DKIM key yet. The rest of this post is about the price.

How big is "a large GPU fleet"? We measured how fast H100, H200 and B200 GPUs sieve, the slow step of
the factoring algorithm, and asked what it takes to break one key in a month. About 1,400 eight-GPU
H100 servers, rented for about $19M. Faster GPUs do not make it cheaper: a B200 server sieves 1.45 times
as fast but rents for three times the price. A gaming card does: on 4 December we rented one RTX 5090
for $0.52 an hour, and it sieved 1.07 times as fast as an H100, with identical results. We measured two test points, after the paper went out; the gaming-card
figures go into its next version.
About 6,900 of them for the sieving, plus a few hundred H100 servers for the final matrix step, which
needs NVLink, bring the bill to about $9M. Supply is the limit: the marketplace we used listed 57 RTX 5090s
that day. The RTX 4090 and Mac mini rows are rough guesses; we could not measure them.

![What it would take to factor one 1024-bit key in 30 days. Starred rows are estimates, not measurements](img/fleet-30-days.png)

## "Nobody is going to break my key"

Most domain owners think this, and for a key of their own they are right today: a month of 1,400 H100 servers is a budget for a state agency or one of the largest cloud
companies, not for a competitor or a spammer. Nobody has published a 1024-bit factorisation yet.
But four things have changed:

- **It got cheaper this year.** The September records were set on rented GPUs with code that AI
  agents wrote. Ten years ago the same job meant a supercomputer and a group of specialists; now it
  is a cloud bill.
- **A shared key splits the bill.** One key costs $9M (gaming cards) to $19M (data-centre GPUs).
  Spread over the 27,153 domains that publish Mailchimp's old `mandrill` record, that is $330–700 a
  domain. Whoever breaks the key for one of them can sign mail for all 27,153.
- **Some keys cost nothing.** Keys from the 2008 Debian bug can be forged today by anyone, for free.
  A 512-bit key took four hours and about $75 of rented machines back in 2015.
- **A signature lives longer than the key.** DKIM signatures are checked years later to prove that
  a leaked email is genuine. Mail signed today with a 1024-bit key can be forged, or denied, once
  that key falls.

Rotating to 2048 bits is a DNS change and a click in your mail provider.

Two smaller findings are urgent today. 380 domains publish keys of 512 bits or less, which
can be factored for about a hundred dollars. And 99 domains publish keys made by the 2008
Debian OpenSSL bug: their private keys are public, so their signatures can be forged now. We
wrote to the 99 Debian-key owners on 4 December, the day before publishing, and name none of these domains.

## We checked our own domains first

Before writing to anyone, we ran the same check on the 13 domains our company owns:

- Our main domain still published Brevo's shared 1024-bit key, left over from a mailing tool we
  stopped using. We deleted it.
- One domain had two SPF records. Receivers treat that as an error, so its SPF failed on
  every message. It also had no DKIM key at all.
- Six domains that send no mail had no SPF or DMARC, so anyone could send mail in their name.

![Our checker on a parked domain before the fix: no SPF, no DMARC](img/check-before-airsignal.png)

The most instructive one was our own Google Workspace domain. DNS held a 2048-bit Google key,
so it looked fine. Cloudflare's DMARC reports told another story: all six messages passed on SPF
alone, and none had a DKIM signature aligned with our domain. Google Admin said "Email
authentication was not verified": Google was not signing our mail with our own domain, so DKIM
could not help DMARC. A key sitting in DNS proves nothing about that; only the signature on the
mail counts.

![Cloudflare DMARC Management: six messages, all passing on SPF alone](img/cloudflare-dmarc-report.png)

![Google Admin: "Email authentication was not verified" for our domain](img/google-not-verified-stale-key.png)

Each fix took minutes. None of these was a decision: old records stay in DNS until someone deletes them.

![After: the parked domain now refuses all mail sent in its name](img/check-after-airsignal.png)

## Check yours

**In the browser:** [our checker](https://superduperai.co/tools/email-check/) reads your domain's DKIM, SPF and DMARC records from public DNS and
says what to change. Nothing is sent to us.

**From the terminal, or in Claude Code:** the same check is a script and a Claude Code skill in
[our repository](https://github.com/SuperDuperAi/dkim-census-2026), with step-by-step instructions for fixing what it finds.

The fixes, in order of urgency:

1. If your DNS has `mandrill._domainkey`, delete it.
2. Move every DKIM key to 2048 bits. On Google Workspace the key is made at
   [admin.google.com → Apps → Gmail → Authenticate email](https://admin.google.com/ac/apps/gmail/authenticateemail):
   pick 2048, publish the TXT record exactly as shown, check that the value in DNS matches, then
   click Start authentication (Google says the record can take up to 48 hours to be recognised). One Workspace can hold several domains: switch *Selected domain*
   and repeat. Microsoft 365 rotates keys in the Defender portal.
   On Cloudflare the record goes in DNS → Records → Add record: type TXT, name
   `google._domainkey`, the whole value on one line.
3. Delete selectors you no longer sign with. Receivers still accept signatures made with an unused key.
4. Publish DMARC with a working report address. Cloudflare's DMARC Management (the domain →
   Email → DMARC Management) adds one for free and keeps your record. Read the reports for two
   to four weeks, then move from `p=none` to `quarantine` and `reject`.
5. If a domain sends no mail, publish `v=spf1 -all`, `v=DMARC1; p=reject` and a null MX (`MX 0 .`, RFC 7505).

![Google Admin: generate a 2048-bit key, publish it, then Start authentication](img/google-generate-2048.png)

![Cloudflare DMARC Management adds its report address to the existing record](img/cloudflare-dmarc-enable.png)

DMARC itself is now specified in RFC 9989 (May 2026), which replaces RFC 7489.

Providers: stop giving one key to many customers. Where the key sits behind a CNAME, one
rotation fixes every customer at once.

## What we did not do

We factored no keys, sent no test mail, and looked only at public DNS records, the same
lookups any receiving mail server makes. We publish totals and provider names, not the list of
domains.

Before publishing we told the providers whose keys are shared (Mailchimp through Intuit's
disclosure programme, Brevo, Microsoft, and the platform
behind the shared SendGrid key) and the owners of the domains with
Debian-weak keys. The numbers describe public DNS on 4 December 2026. A domain that fixed its record after that date
is still counted here. The checker and the figures are a measurement, not a
security audit or legal advice, and come without warranty. If something here is wrong about your
domain or your service, write to us and we will correct it.

The [paper, code and aggregate data](https://github.com/SuperDuperAi/dkim-census-2026) are open. Questions: info@superduperai.co.
