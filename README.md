# Latch URL Safety

A Telegraph Miner for `URL_SAFE_GENERAL` that answers one question: is a URL listed for phishing or malware? It checks five sources and names each one that flags the URL. The URL itself is never opened.

```
GET https://latch-url-safety.vercel.app/url-safe?url=http://malware.wicar.org/data/eicar.com
```

```json
{
  "url": "http://malware.wicar.org/data/eicar.com",
  "verdict": "Malicious",
  "detections": 3,
  "sources_checked": 5,
  "flagged_by": [
    { "source": "The Block List Project", "matched": "malware.wicar.org", "detail": "lists this host (phishing and malware domains)" },
    { "source": "Cloudflare 1.1.1.2", "matched": "malware.wicar.org", "detail": "Cloudflare's malware-blocking resolver 1.1.1.2 refuses to resolve malware.wicar.org" },
    { "source": "Quad9", "matched": "malware.wicar.org", "detail": "Quad9's threat-blocking resolver 9.9.9.9 refuses to resolve malware.wicar.org" }
  ],
  "sources_unavailable": [],
  "summary": "Malicious: http://malware.wicar.org/data/eicar.com is flagged by 3 of 5 sources: …",
  "list_dates": { "The Block List Project": "2026-07-06" }
}
```

## Sources

| Source | What it lists | How it is matched | Terms |
| --- | --- | --- | --- |
| [CERT Polska Warning List](https://cert.pl/en/warning-list/) | phishing and fraud domains | the host and every parent domain, as CERT Polska asks | any use, including commercial |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | phishing links and domains it has tested as still active | the exact URL (either scheme), then the exact host | MIT |
| [The Block List Project](https://github.com/blocklistproject/Lists) | phishing and malware domains | the exact host, with or without `www.` | MIT; the list's own date is returned in `list_dates` |
| Cloudflare 1.1.1.2 | domains on Cloudflare's malware feeds | refuses to resolve the host (0.0.0.0 or Extended DNS Error 15–17) | public resolver |
| Quad9 9.9.9.9 | domains on Quad9's threat feeds | NXDOMAIN where unfiltered DNS (Google 8.8.8.8) resolves the host | public resolver |

Lists that were left out because their terms don't allow paid use, or that need a key:
- **OpenPhish community feed:** non-commercial only.
- **Phishing Army:** CC BY-NC.
- **URLhaus:** needs an Auth-Key since October 2026.
- **PhishTank:** needs an application key.

The lists are fetched from their publishers and cached for an hour (CERT Polska and Phishing.Database) or a day (The Block List Project).

## Rules

- **detections** is the number of sources that flag the URL. Each flagging source appears in `flagged_by`, with what it matched and what that list contains.
- **Malicious** means at least one source flags the URL.
- **Safe** means at least three sources answered, none of them lists the URL, and the host resolves. The summary says that not being listed doesn't prove a page is harmless.
- **Unknown** means the host doesn't resolve, or fewer than three sources could be checked. A source that can't be reached is listed in `sources_unavailable`, never counted as a pass.
- **Shared hosts:** anyone can publish on hosts such as bit.ly, sites.google.com, 000webhostapp.com, weebly.com, github.io and pages.dev. A listing for the whole host says nothing about one URL on it, so only a listed URL on such a host counts. Phishing.Database lists `sites.google.com` and `bit.ly` as whole hosts, and this rule stops them flagging every link on those hosts.
- **Input:** a URL or host is accepted with or without `http(s)://`. Defanged `hxxp` and `[.]` are accepted. Anything other than http or https gets `422`.

Quad9 also blocks domains on the CERT Polska list, so a Polish phishing domain can be counted by both. Each is a separate operator's decision to refuse it.

## Run it

```
npm ci
npm test          # offline: list extracts in the published formats, DNS mocked
npm run serve     # http://localhost:3000/url-safe?url=example.com
```

Each request and answer is logged as one JSON line, so a validation run can be checked afterwards.

MIT licence.

## On Telegraph

- **Miner 7869** on the Telegraph network (Ethereum Sepolia testnet), floor price $0.01 test USDC.
- Live endpoint: [https://latch-url-safety.vercel.app/url-safe](https://latch-url-safety.vercel.app/url-safe), hosted on Vercel.
- Validation by Telegraph's own validator:
  - `URL_SAFE_GENERAL`: **Approved**, passed 4 of 5 graded questions; needed 3 (2026-12-31 05:49 UTC).
  Check it yourself: `curl https://devnode.telegraphprotocol.com/api/miners/7869/validation`
- Bought through Telegraph MCP: receipt `0xef5df547…a4919b`, recorded in [`evidence/part2-mcp/2026-12-31T07-15-45-260Z-miners-paid.json`](https://github.com/Alike001/latch/blob/main/evidence/part2-mcp/2026-12-31T07-15-45-260Z-miners-paid.json).
- Part of [Latch](https://github.com/Alike001/latch), Telegraph Season II Part 2. The demo video and every Miner's results are in [`docs/PART2_SUBMISSION.md`](https://github.com/Alike001/latch/blob/main/docs/PART2_SUBMISSION.md).

