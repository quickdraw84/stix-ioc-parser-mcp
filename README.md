## What does STIX 2.1 IOC Parser MCP do?

**STIX 2.1 IOC Parser MCP** is a 100% local, zero-browser Python Apify Actor that ingests **STIX 2.1** threat intelligence JSON bundles, validates SDO/SRO/SCO structural requirements, extracts flattened SIEM-ready Indicators of Compromise (IPv4, IPv6, domains, URLs, MD5/SHA-1/SHA-256 hashes, emails, CVEs), maps **MITRE ATT&CK** techniques, and builds relationship graph edges.

No external threat-intel keys or browsers are required — threat bundles stay inside the Apify container (with optional SSRF-guarded HTTP/HTTPS URL fetching).

---

## Key Features

- **STIX 2.1 SDO/SRO Validation:** Verifies bundle envelope, UUIDv4 STIX identifiers (`<type>--<uuid>`), ISO-8601 timestamps, `indicator` patterns, `malware.is_family`, and `relationship`/`sighting` referential integrity.
- **Indicator Pattern & SCO Extraction:** Parses STIX 2.1 pattern expressions as well as standalone Cyber Observable Objects (`ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr`, `file.hashes`) and `vulnerability` CVEs, with optional `defang: true` and `iocTypes` filtering.
- **MITRE ATT&CK & Graph Edges:** Extracts `mitre-attack` technique IDs (`Txxxx`, `Txxxx.xxx`), kill-chain tactics, and directed graph edges (`sourceRef -> relationshipType -> targetRef`).

---

## Example Input (`dryRun: false`)

```json
{
    "stixBundles": ["{\"type\":\"bundle\",\"id\":\"bundle--...\",\"objects\":[...]}"],
    "defang": false,
    "dryRun": false
}
```

---

## Example Output (Dataset Item)

```json
{
    "index": 1,
    "bundleId": "bundle--44af6c39-c09b-49c5-9de2-394224b04700",
    "validation": { "valid": true, "errorCount": 0, "warningCount": 0 },
    "summary": {
        "objectCount": 10,
        "iocCount": 9,
        "mitreAttackCount": 1,
        "relationshipCount": 3
    },
    "status": "succeeded",
    "dryRun": false
}
```

---

## MCP Integration

Connect SOC triage, SOAR, or threat-hunting agents via the **Apify MCP Server** (`mcp.apify.com`) to `quickdraw/stix-ioc-parser-mcp` to turn STIX 2.1 feeds into normalized SIEM IOCs and MITRE ATT&CK graphs.

---

## Pay-Per-Event Pricing

| Event | Price | Notes |
| :--- | :--- | :--- |
| `bundle-parsed` | **$0.005 / bundle** | Charged once per successfully parsed STIX 2.1 bundle in live mode (`dryRun: false`). |
| `dryRun: true` | **Free** | Executes full local STIX 2.1 validation, IOC extraction, and graph mapping without PPE charges. |
