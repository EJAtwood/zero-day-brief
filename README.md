# Zero Day Brief (portable)

A self-hosted SOC wall dashboard for new exploited vulnerabilities, critical CVEs,
malicious open source packages and zero day news. Python 3.8+ standard library only:
no pip installs, no API keys, nothing leaves the machine except GETs to public feeds.

## Run it

    Windows:  double-click run.bat        (or: py serve.py)
    macOS/Linux:  ./run.sh                (or: python3 serve.py)

Then open http://localhost:8787 and press **W** (or Wall mode) for full screen. Panels flip one page every 30 s (Space pauses, - / + change the interval).
The server pulls all feeds at start, then every 60 minutes. **Refresh** (or R) pulls
everything again on demand, in about 20 to 40 seconds.

Options: `--every 30` (minutes between pulls, 0 = off), `--port 9000`,
`--bind 0.0.0.0` to show it on a wall PC elsewhere on your network.

## Feeds (allowlist these on a corporate proxy)

| Host | What |
|---|---|
| www.cisa.gov | CISA KEV catalog JSON |
| api.first.org | EPSS scores |
| services.nvd.nist.gov | New critical CVEs, CVSS vectors for KEV |
| osv-vulnerabilities.storage.googleapis.com, api.osv.dev | Malicious packages, package advisories |
| raw.githubusercontent.com | CISA Vulnrichment SSVC values, Metasploit module metadata, nuclei CVE templates |
| api.vulncheck.com | VulnCheck KEV (needs a free community token in `VULNCHECK_API_TOKEN`) |
| gitlab.com | Exploit-DB exploit index CSV |
| api.msrc.microsoft.com, sec.cloudapps.cisco.com, security.paloaltonetworks.com, filestore.fortinet.com, www.ivanti.com | Vendor PSIRT advisories (Chrome releases come via feeds.feedburner.com) |
| www.bleepingcomputer.com, feeds.feedburner.com, www.securityweek.com, therecord.media, krebsonsecurity.com, isc.sans.edu | News RSS |

`HTTPS_PROXY` is honored. Set `NVD_API_KEY` for faster NVD pulls (optional).

## Files

- `collect.py` pulls feeds and writes `brief.json`. Run alone for a one-off pull.
- `serve.py` serves the dashboard and powers Refresh.
- `dashboard.html` the page. Also works as a static page next to a `brief.json`.
- `analysis.json` optional analyst read (headline, BLUF, priorities). If present it
  shows in "What matters now". Edit by hand, or have an approved AI tool write it.

## Configuration

Copy `config.example.js` to `config.js` next to the dashboard and edit it to set your
time zone, schedule label, confirmed stack, tool names for the "Where to check" hints,
and (for a Claude-hosted copy) the refresh trigger id. `config.js` is git-ignored, so
deployment details stay out of the repository. Without it the dashboard uses the
browser's time zone, an empty confirmed stack and generic tool names.

## Decision hints

- **SSVC hint** follows CISA's coordinator tree v2.0.3 (verified Dec 14, 2026 against
  CISA's SSVC Guide Table 9 and CERT/CC's published table). Exploitation comes from KEV
  (active), news mentions (PoC), CISA Vulnrichment, or none; the strongest evidence wins.
  Automatable and Technical Impact come from CISA Vulnrichment when CISA has scored the
  CVE, otherwise they are estimated from the CVSS vector. Each chip is tagged CISA, mix
  or est. Mission and Well-being comes from the stack watchlist (Stack and SSVC button).
  A starting point for triage, not the decision.
- **Evidence**: each CVE lists CISA KEV, VulnCheck KEV (with lead time over CISA,
  report links, XDB exploits), public exploit code (Metasploit, Exploit-DB, nuclei) and
  vendor advisories. Exploitation is active for CISA or VulnCheck KEV, poc for a public
  exploit or a news mention, otherwise none.
- **BOD 26-04** shows CISA's federal response timeline (FSU, 60D, 14D, 3D, 3DF) for
  the item if internet-facing / if internal. A yardstick, not a mandate outside federal agencies.
- **How it works** (button or ? key) explains every step, with data flow diagrams and
  the full decision tables drawn from the code.
