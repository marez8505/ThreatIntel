# ThreatIntel Sample Feeds

This directory contains three realistic sample IOC feeds for demonstrating
the ThreatIntel platform's multi-format ingestion and correlation capabilities.

---

## Feeds Overview

### `sample_feed_1.csv` — DarkViper APT Campaign

**Format:** CSV  
**IOC Count:** ~50  
**Confidence Rating:** 4/5  
**Campaign:** DarkViper APT  
**Threat Type:** Malware C2 / APT

A fictitious advanced persistent threat (APT) campaign targeting government,
defense, and financial sector organizations. Contains a mix of:

- IPv4 C2 server addresses (including Tor exit nodes in the 185.220.101.x range)
- DGA-generated and infrastructure-masquerading domains
- SHA-256 file hashes for implant and loader artifacts
- Malicious URLs for C2 panels, dropper downloads, and beacon endpoints
- Email addresses used for lure delivery

**IOC Types in Feed:**
- 14 × IPv4
- 11 × Domain
- 8 × SHA-256, 1 × SHA-1, 1 × MD5
- 7 × URL
- 4 × Email

---

### `sample_feed_2.json` — CredStorm Phishing Campaign

**Format:** JSON  
**IOC Count:** ~30  
**Confidence Rating:** 4/5  
**Campaign:** CredStorm  
**Threat Type:** Phishing / Credential Harvesting

A fictitious large-scale credential harvesting campaign impersonating PayPal,
Microsoft, Amazon, and banking brands. Contains:

- Phishing domains with suspicious TLDs (.xyz, .top, .club, .site)
- Phishing URLs with credential submission endpoints
- Sender email addresses used in phishing lures
- Hosting infrastructure IPs

**Overlap with Feed 1:** 10–12 IOCs shared with DarkViper feed
(185.234.219.45, 45.153.160.140, darkvipr-update1.xyz, etc.)
demonstrating cross-campaign infrastructure sharing.

---

### `sample_stix_bundle.json` — STIX 2.1 Multi-Campaign Bundle

**Format:** STIX 2.1  
**Indicators:** 20  
**Malware Objects:** 3 (DarkViper RAT, CredStorm Kit, DarkViper Loader)  
**Attack-Pattern Objects:** 5 (T1071.001, T1566.002, T1583.001, T1090.003, T1486)  
**Relationships:** 51  
**Confidence:** 4/5

A fully valid STIX 2.1 bundle combining indicators from both campaigns with:

- Indicator → indicates → Malware relationships
- Indicator → uses → Attack-Pattern relationships
- Malware → uses → Malware (loader chain)
- Campaign objects for both DarkViper and CredStorm
- Identity object for tool provenance

All STIX objects conform to the OASIS STIX 2.1 specification.

---

## Overlapping IOCs (Cross-Feed Correlation Targets)

The following IOCs appear in multiple feeds to enable correlation testing:

| IOC Value | Feed 1 | Feed 2 | Feed 3 (STIX) | Note |
|-----------|--------|--------|---------------|------|
| 185.234.219.45 | ✓ | ✓ | ✓ | Shared C2/phishing host |
| 45.153.160.140 | ✓ | ✓ | ✓ | Shared hosting |
| darkvipr-update1.xyz | ✓ | ✓ | ✓ | Cross-campaign domain |
| darkvipr-update2.xyz | ✓ | ✓ | ✓ | Cross-campaign domain |
| secure-api-gateway.net | ✓ | ✓ | ✓ | Shared infrastructure |
| b94f6f125c79e3a5... (SHA-256) | ✓ | ✓ | ✓ | Shared toolkit hash |
| 185.220.101.47 | ✓ | — | ✓ | Tor exit/C2 |
| http://185.234.219.45/gate.php | ✓ | — | ✓ | C2 panel |
| http://darkvipr-update1.xyz/payload/loader.exe | ✓ | — | ✓ | Dropper URL |

---

## Usage

```bash
# Ingest and display Feed 1
python -m threatintel ingest --feed feeds/sample_feed_1.csv --type csv --confidence 4 --enrich

# Ingest and display Feed 2
python -m threatintel ingest --feed feeds/sample_feed_2.json --type json --confidence 4 --enrich

# Parse the STIX bundle
python -m threatintel ingest --feed feeds/sample_stix_bundle.json --type stix --enrich

# Run full correlation across all feeds
python -m threatintel correlate --feeds-dir feeds/ --output demo_output/correlations.json

# Generate HTML report
python -m threatintel report --feeds-dir feeds/ --format html --output demo_output/

# Full demo (all stages)
python -m threatintel demo
```

---

*These feeds contain entirely fictitious IOC data for demonstration purposes.
Any resemblance to real threat actor infrastructure is coincidental.*
