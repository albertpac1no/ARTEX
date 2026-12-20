---
name: dc-waf-detection
description: Fingerprint web application firewalls and CDN stacks to choose appropriate evasion and transport.
license: Apache-2.0
metadata:
  artex:
    agents:
    - worker
    roles:
    - reconnaissance
    phases:
    - recon
    tags:
    - recon
    - waf
    - cdn
    - fingerprinting
    risk: low
    source: packages/decepticon/decepticon/skills/standard/recon/web-recon/waf-detection/SKILL.md
    license: Apache-2.0
---

> Adapted for ARTEX from an upstream Apache-2.0 skill. Source path,
> license, and hashes are recorded in the skill frontmatter and
> `decepticon-provenance.yaml` (see `THIRD_PARTY_NOTICES.md`).

# WAF Detection & Fingerprinting

Identify any front-end shield (Cloudflare, AWS WAF, Akamai, Imperva, etc.) so exploit can choose appropriate evasion (encoding, payload obfuscation, alternate transport). A multi-proxy/CDN stack is also the recognition signal for HTTP request smuggling — note this for handoff.

## Tooling

```bash
# wafw00f
wafw00f https://<target>

# Manual detection via response patterns
curl -s "https://<target>/?id=1' OR '1'='1" -I | grep -iE '(server|x-cdn|cf-ray|x-sucuri|x-aws)'
```

## Known WAF Indicators

| WAF | Signal |
|-----|--------|
| Cloudflare | `CF-RAY` header, `__cfduid` cookie |
| AWS WAF | `x-amzn-requestid` header |
| Akamai | `AkamaiGHost` server header |
| Imperva | `X-CDN` header, `incap_ses` cookie |
| Sucuri | `X-Sucuri-ID` header |
| F5 BIG-IP | `BIGipServer` cookie |

## Multi-Proxy / Smuggling Signal

If the response chain shows TWO different `Server:` strings on subsequent requests, or a CDN front in front of an origin server with different framing, **note this in the handoff under "Frontend stack"** — it is the recognition signal for HTTP request smuggling routing in exploit.
