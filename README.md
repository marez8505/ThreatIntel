# ThreatIntel

**Threat Intelligence Aggregator and IOC Enrichment Platform**

> Author: Edward Marez | License: MIT

ThreatIntel is a production-quality Python platform demonstrating **Tier 2–3 SOC and Cyber Threat Intelligence (CTI) analyst capabilities**. It ingests, enriches, correlates, and exports Indicators of Compromise (IOCs) from multiple threat intelligence feeds, mapping findings to the MITRE ATT&CK framework and generating analyst-ready reports.

---

## Table of Contents

- [What Is Threat Intelligence?](#what-is-threat-intelligence)
- [Key CTI Concepts](#key-cti-concepts)
- [Features](#features)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Project Structure](#project-structure)
- [Module Overview](#module-overview)
- [IOC Types and Validation](#ioc-types-and-validation)
- [STIX 2.1 Processing](#stix-21-processing)
- [Reputation Scoring Model](#reputation-scoring-model)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Sample Feeds](#sample-feeds)
- [Running Tests](#running-tests)
- [Development](#development)

---

## What Is Threat Intelligence?

**Cyber Threat Intelligence (CTI)** is structured, analyzed information about current and potential threats to an organization. It answers the question: *What are adversaries doing, how are they doing it, and what artifacts do they leave behind?*

### The Intelligence Lifecycle

```
Planning → Collection → Processing → Analysis → Dissemination → Feedback
```

1. **Planning**: Define intelligence requirements (what threats matter to us?)
2. **Collection**: Gather raw data from feeds, OSINt, dark web monitoring, internal telemetry
3. **Processing**: Parse, normalize, deduplicate IOC data
4. **Analysis**: Enrich IOCs, cluster campaigns, map to ATT&CK
5. **Dissemination**: Generate reports, push to SIEM/SOAR, export STIX bundles
6. **Feedback**: Validate intelligence quality, refine collection

### IOC Lifecycle

An **Indicator of Compromise (IOC)** is a forensic artifact that identifies malicious activity:

```
Ingestion → Validation → Enrichment → Scoring → Correlation → Reporting → Expiry
```

IOCs have a **Time-to-Live (TTL)**: IPs rotate, domains get taken down, hashes become stale. ThreatIntel tracks `first_seen`, `last_seen`, and applies exponential decay scoring to age-based relevance.

---

## Key CTI Concepts

### STIX 2.1 (Structured Threat Information eXpression)

[STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/) is the industry-standard JSON-based language for representing threat intelligence. ThreatIntel generates and parses valid STIX 2.1 bundles containing:

| STIX Object | Purpose |
|---|---|
| `indicator` | Represents an IOC with a detection pattern |
| `malware` | Describes a malware family or instance |
| `attack-pattern` | References a MITRE ATT&CK technique |
| `relationship` | Links objects (indicator → indicates → malware) |
| `campaign` | Groups indicators by threat actor activity |
| `identity` | Tool provenance and organizational context |
| `observed-data` | Raw cyber observable sightings |

STIX patterns describe what to detect:
```
[ipv4-addr:value = '185.220.101.47']
[domain-name:value = 'darkvipr-update1.xyz']
[file:hashes.'SHA-256' = 'b94f6f...']
```

### TAXII (Trusted Automated eXchange of Intelligence Information)

TAXII is the transport protocol for sharing STIX data. While ThreatIntel focuses on local STIX bundle processing (not live TAXII clients), the generated bundles are fully compatible with TAXII 2.1 collections.

### Diamond Model of Intrusion Analysis

The [Diamond Model](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf) describes intrusions along four axes:

```
        Adversary
       /        \
Capability      Infrastructure
       \        /
         Victim
```

ThreatIntel tracks all four axes:
- **Adversary**: Campaign name, threat actor attribution
- **Capability**: File hashes, TTPs (MITRE techniques)
- **Infrastructure**: IP addresses, domains, C2 URLs
- **Victim**: Not directly tracked, but threat categories imply targeting

### ATT&CK Framework

The [MITRE ATT&CK Enterprise Matrix](https://attack.mitre.org/matrices/enterprise/) catalogs 14 tactic categories and hundreds of techniques observed in real-world intrusions. ThreatIntel maps IOC characteristics to relevant techniques:

| IOC Type | Common Techniques |
|---|---|
| IP Address (C2) | T1071.001 (Web Protocols), T1090.003 (Multi-hop Proxy) |
| Domain (DGA) | T1071.004 (DNS), T1583.001 (Acquire Domains) |
| Phishing URL | T1566.002 (Spearphishing Link), T1204 (User Execution) |
| File Hash | T1059 (Scripting), T1027 (Obfuscated Files) |
| Email | T1566.001 (Spearphishing Attachment) |

### IOC Feeds and Confidence

Threat intelligence feeds vary enormously in quality. ThreatIntel assigns a **1–5 confidence rating** to each feed:

| Rating | Meaning |
|---|---|
| 5/5 | Internal IR team, vetted ISAC feed |
| 4/5 | Commercial threat intel provider |
| 3/5 | Open-source/community feed (OSINT) |
| 2/5 | Low-confidence automated feed |
| 1/5 | Unverified crowdsourced data |

---

## Features

- **Multi-format ingestion**: CSV, JSON, STIX 2.1, OpenIOC XML, plain text
- **IOC validation**: IPv4/IPv6 (RFC, private/bogon), domains (TLD + DGA entropy), hashes (MD5/SHA-1/SHA-256), URLs (scheme + suspicious paths), emails
- **Offline enrichment**: Geolocation heuristics, WHOIS-style context, DGA scoring, Tor exit detection, CDN identification — no external API calls required
- **Reputation scoring (0–100)**: Multi-signal scoring combining feed presence, confidence, age decay, context signals, campaign association, and MITRE breadth
- **MITRE ATT&CK mapping**: Automatic technique suggestion from IOC type + threat categories
- **Cross-feed correlation**: 6 correlation methods (exact overlap, campaign clustering, /24 subnet proximity, domain pattern, temporal co-occurrence, MITRE technique overlap)
- **STIX 2.1 export**: Generate valid bundles with indicators, malware, attack-patterns, and relationships
- **HTML + JSON reports**: Self-contained dark-theme HTML report with KPIs, correlation tables, and ATT&CK coverage
- **Feed lifecycle**: TTL-based expiry, first/last seen tracking, deduplication across feeds
- **Full CLI**: `ingest`, `enrich`, `correlate`, `report`, `export`, `demo` commands

---

## Quick Start

### Prerequisites

Python 3.8+ required.

```bash
# Clone / navigate to project
cd ThreatIntel/

# Install dependencies
pip install -r requirements.txt

# Install as package (optional)
pip install -e .
```

### Run the Demo

```bash
python -m threatintel demo
```

This runs the full pipeline on the included sample feeds and generates reports in `demo_output/`:

```
demo_output/
├── threat_report.html    ← Open in browser
├── threat_report.json    ← Machine-readable report
├── correlations.json     ← Correlation clusters
└── export_stix.json      ← STIX 2.1 bundle
```

---

## CLI Reference

### `ingest` — Parse and display a feed

```bash
python -m threatintel ingest --feed feeds/sample_feed_1.csv --type csv --confidence 4
python -m threatintel ingest --feed feeds/sample_feed_2.json --enrich
python -m threatintel ingest --feed feeds/sample_stix_bundle.json --type stix --limit 30
```

| Flag | Description |
|---|---|
| `--feed FILE` | Path to feed file (required) |
| `--type FORMAT` | Force format: `csv`, `json`, `stix`, `text`, `openioc` |
| `--confidence N` | Feed confidence 1–5 (default: 3) |
| `--campaign NAME` | Campaign name for IOCs without one |
| `--limit N` | Max IOCs to display (default: 20) |
| `--enrich` | Enrich and score before display |

### `enrich` — Enrich a single IOC

```bash
python -m threatintel enrich --ioc 185.220.101.47 --type ip
python -m threatintel enrich --ioc darkvipr-update1.xyz --type domain
python -m threatintel enrich --ioc "http://evil.com/gate.php" --type url
python -m threatintel enrich --ioc b94f6f125c79e3a5ffaa826f584c10d52ada669e6762ea2a6b684f8f39a73e88 --json
```

| Flag | Description |
|---|---|
| `--ioc VALUE` | IOC value to enrich (required) |
| `--type TYPE` | Override type: `ip`, `domain`, `url`, `md5`, `sha256`, `email` |
| `--campaign NAME` | Campaign context |
| `--feed FEED_ID` | Feed source label (default: `cli`) |
| `--json` | Output as JSON instead of formatted text |

### `correlate` — Cross-feed correlation analysis

```bash
python -m threatintel correlate --feeds-dir feeds/ --output correlations.json
python -m threatintel correlate --feeds-dir feeds/ --min-cluster-size 3
```

| Flag | Description |
|---|---|
| `--feeds-dir DIR` | Directory of feed files (required) |
| `--output FILE` | Output JSON file (default: `correlations.json`) |
| `--confidence N` | Default feed confidence |
| `--min-cluster-size N` | Min IOCs per cluster (default: 2) |

### `report` — Generate threat report

```bash
python -m threatintel report --feeds-dir feeds/ --format html --output ./report/
python -m threatintel report --feeds-dir feeds/ --format json --output report.json
python -m threatintel report --feeds-dir feeds/ --format both --output ./report/
```

| Flag | Description |
|---|---|
| `--feeds-dir DIR` | Directory of feed files (required) |
| `--format FORMAT` | `html`, `json`, or `both` (default: `html`) |
| `--output PATH` | Output directory (HTML) or file (JSON) |
| `--title TEXT` | Report title |

### `export` — Export enriched IOCs

```bash
python -m threatintel export --feeds-dir feeds/ --format stix --output export.json
python -m threatintel export --feeds-dir feeds/ --format csv --output iocs.csv
python -m threatintel export --feeds-dir feeds/ --format json --output iocs.json --active-only
```

| Flag | Description |
|---|---|
| `--feeds-dir DIR` | Directory of feed files (required) |
| `--format FORMAT` | `stix`, `csv`, or `json` (default: `stix`) |
| `--output FILE` | Output file path |
| `--active-only` | Export only non-expired IOCs |

### `demo` — Full end-to-end demo

```bash
python -m threatintel demo
python -m threatintel demo --feeds-dir feeds/ --output-dir demo_output/
```

---

## Project Structure

```
ThreatIntel/
├── threatintel/
│   ├── __init__.py            # Package exports, version
│   ├── __main__.py            # python -m threatintel entry point
│   ├── main.py                # CLI: argparse dispatch for all commands
│   ├── ioc_types.py           # IOC dataclass + type validation functions
│   ├── ioc_parser.py          # Multi-format feed parser
│   ├── stix_processor.py      # STIX 2.1 bundle generation and parsing
│   ├── enrichment_engine.py   # Offline IOC context enrichment
│   ├── reputation_scorer.py   # Multi-signal 0-100 reputation scoring
│   ├── correlator.py          # Cross-feed IOC correlation (6 methods)
│   ├── mitre_mapper.py        # MITRE ATT&CK technique catalog + mapping
│   ├── feed_manager.py        # Feed ingestion, deduplication, TTL lifecycle
│   ├── report_generator.py    # HTML + JSON report generation (Jinja2)
│   └── utils.py               # Terminal output, JSON serialization, pipeline helper
├── feeds/
│   ├── sample_feed_1.csv          # DarkViper APT campaign (50 IOCs)
│   ├── sample_feed_2.json         # CredStorm phishing campaign (30 IOCs)
│   ├── sample_stix_bundle.json    # STIX 2.1 bundle (20 indicators, 3 malware objects)
│   └── README.md
├── tests/
│   ├── __init__.py
│   ├── test_ioc_parser.py         # Parser + type validation tests
│   ├── test_stix_processor.py     # STIX generation + parsing tests
│   ├── test_reputation_scorer.py  # Scoring signal tests
│   └── test_correlator.py         # Correlation method tests
├── requirements.txt
├── setup.py
├── LICENSE
└── README.md
```

---

## Module Overview

### `ioc_types.py`

Core type system for the platform.

- `IOCType` enum: `IPV4`, `IPV6`, `DOMAIN`, `URL`, `MD5`, `SHA1`, `SHA256`, `EMAIL`, `UNKNOWN`
- `IOCStatus` enum: `ACTIVE`, `EXPIRED`, `WHITELISTED`, `REVOKED`
- `ThreatCategory` enum: `MALWARE_C2`, `PHISHING`, `RANSOMWARE`, `APT`, `BOTNET`, etc.
- `IOC` dataclass: canonical IOC record with `to_dict()` / `from_dict()` serialization
- Validation functions: `validate_ipv4()`, `validate_domain()`, `validate_hash()`, etc.
- `detect_ioc_type(value)`: auto-classifies any string to its IOC type

**DGA Detection**: Domain generation algorithm (DGA) scoring uses Shannon entropy and consonant-to-vowel ratio to identify algorithmically generated domain names.

### `ioc_parser.py`

Multi-format feed parser with automatic format detection.

| Format | Detection | Notes |
|---|---|---|
| Plain text | `.txt`, `.lst` | One IOC per line, `#` comments |
| CSV | `.csv` | Auto-detects IOC column by header priority |
| JSON | `.json` | Handles flat lists, list-of-objects, wrapped objects |
| STIX 2.1 | `.json` with `"type":"bundle"` | Full STIX pattern extraction |
| OpenIOC | `.ioc`, `.xml` | Parses `IndicatorItem` elements |

### `stix_processor.py`

Generates and validates STIX 2.1 bundles compliant with [OASIS STIX 2.1 spec](https://docs.oasis-open.org/cti/stix/v2.1/).

```python
processor = STIXProcessor()
bundle = processor.generate_bundle(ioc_list, include_malware=True, include_attack_patterns=True)
is_valid, errors = processor.validate_bundle(bundle)
processor.save_bundle(bundle, "export.json")
```

### `enrichment_engine.py`

Fully offline enrichment — no external API calls.

| IOC Type | Enrichment Data |
|---|---|
| IPv4 | RFC validation, private/bogon/Tor, geolocation heuristics, WHOIS hint |
| Domain | TLD reputation, DGA score (entropy + consonant ratio), CDN detection, punycode |
| URL | Scheme, host analysis, suspicious path keywords, malware file extensions |
| Hash | Null hash detection (empty file MD5/SHA), hash type classification |
| Email | Domain analysis, disposable provider detection |

### `reputation_scorer.py`

Computes a **0–100 risk score** from 7 weighted signals:

| Signal | Weight | Description |
|---|---|---|
| Base type | ~10 | Inherent risk of IOC type (hash > URL > IP > email) |
| Feed presence | 25 | Diminishing returns per feed (7→5→4→3→2 pts) |
| Feed confidence | 20 | Average confidence weighted by feed reliability |
| Recency | 15 | Exponential decay with 30-day half-life |
| Context | 20 | Enrichment signals: Tor, DGA, CDN, high-risk country |
| Campaign | 10 | Known campaign association + severity bonus |
| MITRE breadth | 10 | More mapped techniques = higher operational sophistication |

Score bands: `BENIGN (<20)` | `LOW (20-39)` | `MEDIUM (40-59)` | `HIGH (60-79)` | `CRITICAL (≥80)`

### `correlator.py`

Six correlation methods to identify related IOCs:

1. **Cross-feed exact** — Same IOC value in 2+ feeds (highest confidence)
2. **Campaign attribution** — IOCs sharing the same threat actor label
3. **Subnet proximity** — IPs sharing a /24 subnet (shared hosting infrastructure)
4. **Domain pattern** — Subdomains sharing the same registered domain
5. **Temporal co-occurrence** — IOCs observed in the same time window with overlapping threat categories
6. **MITRE technique overlap** — IOCs sharing 2+ ATT&CK technique IDs (same TTP profile)

### `mitre_mapper.py`

Maps IOC characteristics to MITRE ATT&CK Enterprise techniques using a curated catalog of 35+ techniques across 14 tactics. Mapping considers:
- IOC type (which technique types typically produce this artifact)
- Threat category
- Enrichment context (Tor → T1090.003, DGA → T1071.004, suspicious URL → T1105)

### `feed_manager.py`

Central IOC store with lifecycle management:

```python
mgr = FeedManager(default_ttl_days=90)
mgr.ingest("feeds/sample_feed_1.csv", confidence=4)
mgr.ingest("feeds/sample_feed_2.json", confidence=4)
mgr.expire_stale()                     # Mark old IOCs expired
iocs = mgr.get_active_iocs()           # Active only
iocs = mgr.get_high_risk_iocs(min_score=60)
mgr.export_csv("export.csv")
mgr.export_json("export.json")
```

Deduplication key: `(ioc_type, normalized_value)` — same IP appearing in 3 feeds becomes one IOC with all 3 feed IDs in `feed_sources`.

---

## IOC Types and Validation

### IPv4/IPv6 Validation

```python
from threatintel.ioc_types import validate_ipv4

result = validate_ipv4("185.220.101.47")
# {
#   "valid": True,
#   "is_private": False,
#   "is_bogon": False,
#   "is_loopback": False,
#   "network_class": "B",
#   "possible_tor_exit": True    ← heuristic from prefix tables
# }
```

RFC 1918 private ranges (10.x, 172.16-31.x, 192.168.x), link-local (169.254.x), loopback (127.x), and IANA reserved ranges are all flagged. Private IPs automatically receive a large negative score adjustment.

### Domain DGA Scoring

```python
from threatintel.ioc_types import validate_domain

validate_domain("xvnqpkrtdmb.top")
# {"dga_score": 0.72, "entropy": 3.81, "consonant_ratio": 4.5, "tld_suspicious": True}

validate_domain("google.com")
# {"dga_score": 0.04, "entropy": 2.25, "consonant_ratio": 1.5, "tld_suspicious": False}
```

DGA score = `entropy_weight(0.45) + consonant_ratio_weight(0.35) + length_weight(0.20)`

### File Hash Validation

MD5 (32 hex) → SHA-1 (40 hex) → SHA-256 (64 hex) detected by length. Known null hashes (empty file) are flagged and scored very low.

---

## STIX 2.1 Processing

### Generating a Bundle

```python
from threatintel import STIXProcessor, FeedManager, EnrichmentEngine, ReputationScorer

mgr = FeedManager()
mgr.ingest("feeds/sample_feed_1.csv", confidence=4)
iocs = mgr.get_active_iocs()

# Enrich and score
engine = EnrichmentEngine()
engine.enrich_batch(iocs)
scorer = ReputationScorer()
scorer.score_batch(iocs)

# Generate STIX bundle
processor = STIXProcessor()
bundle = processor.generate_bundle(iocs, include_malware=True, include_attack_patterns=True)
is_valid, errors = processor.validate_bundle(bundle)
processor.save_bundle(bundle, "export.json")
```

### Bundle Contents

```json
{
  "type": "bundle",
  "spec_version": "2.1",
  "id": "bundle--<uuid>",
  "objects": [
    {"type": "identity", ...},
    {"type": "indicator", "pattern": "[ipv4-addr:value = '185.220.101.47']", ...},
    {"type": "malware", "name": "DarkViper RAT", ...},
    {"type": "attack-pattern", "external_references": [{"external_id": "T1071.001"}], ...},
    {"type": "relationship", "relationship_type": "indicates", ...},
    ...
  ]
}
```

---

## Reputation Scoring Model

```
Score = base_type + feed_presence + feed_confidence + recency + context + campaign + mitre
        (0-10)     (0-25)           (0-20)             (0-15)    (-15 to +20) (0-10) (0-10)
```

Clamped to [0, 100].

**Negative adjustments** (context signal):
- Private IP: −15
- CDN/known benign domain: −10
- Null hash: −10

**Positive boosts** (context signal):
- Tor exit node: +10
- DGA candidate: +8
- High-risk country (RU/CN/KP/IR): +7
- Suspicious TLD: +5
- Malware file extension in URL: +6
- Suspicious URL path: +5

---

## MITRE ATT&CK Mapping

```python
from threatintel import MitreMapper, IOC, IOCType, ThreatCategory
from datetime import datetime, timezone

ioc = IOC("185.220.101.47", IOCType.IPV4,
           threat_categories=[ThreatCategory.MALWARE_C2],
           feed_sources=["f1"])

mapper = MitreMapper()
techniques = mapper.map_ioc(ioc)
# [
#   {"id": "T1090.003", "name": "Proxy: Multi-hop Proxy", "tactic": "Command and Control", ...},
#   {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols", ...},
#   ...
# ]
```

---

## Sample Feeds

Three realistic sample feeds are included in `feeds/`:

| Feed | Format | IOCs | Campaign | Notes |
|---|---|---|---|---|
| `sample_feed_1.csv` | CSV | 50 | DarkViper APT | C2 IPs, DGA domains, hashes, URLs |
| `sample_feed_2.json` | JSON | 30 | CredStorm | Phishing domains, URLs, emails |
| `sample_stix_bundle.json` | STIX 2.1 | 20 indicators + 82 objects total | Both | Full STIX bundle with relationships |

**10–12 IOCs overlap across feeds** to demonstrate correlation detection.

---

## Running Tests

```bash
# From ThreatIntel/ directory
python -m pytest tests/ -v

# Or with unittest
python -m unittest discover tests/ -v

# Individual test files
python -m pytest tests/test_ioc_parser.py -v
python -m pytest tests/test_stix_processor.py -v
python -m pytest tests/test_reputation_scorer.py -v
python -m pytest tests/test_correlator.py -v
```

Test coverage includes:
- 100+ assertions across 4 test files
- All IOC type validators
- Multi-format parser (text, CSV, JSON, STIX, OpenIOC)
- STIX bundle generation and validation
- Reputation scoring signals (feed presence, confidence, recency, context, campaign, MITRE)
- All 6 correlation methods
- Feed overlap matrix

---

## Development

### Adding a New Feed Format

1. Add a parser function in `ioc_parser.py` (see `parse_text()` as a template)
2. Register the format in the `dispatch` dict in `parse_feed()`
3. Add detection logic to `detect_format()` if needed
4. Add tests to `tests/test_ioc_parser.py`

### Adding a MITRE Technique

Edit `MITRE_TECHNIQUE_CATALOG` in `mitre_mapper.py`:
```python
"T1234.001": {
    "name": "My New Technique",
    "tactic": "Command and Control",
    "description": "Adversaries...",
    "ioc_types": [IOCType.DOMAIN, IOCType.URL],
    "categories": [ThreatCategory.MALWARE_C2],
}
```

### Extending the Reputation Scorer

Adjust weight constants at the top of `reputation_scorer.py`:
```python
WEIGHT_FEED_PRESENCE = 25
WEIGHT_FEED_CONFIDENCE = 20
WEIGHT_AGE = 15
# ...
```

Add a new scoring factor by implementing `_score_new_factor(self, ioc: IOC) -> float` and adding it to `_compute_breakdown()`.

---

## License

MIT License — Copyright (c) 2024 Edward Marez

See [LICENSE](LICENSE) for full text.

---

*ThreatIntel demonstrates practical CTI engineering skills: STIX 2.1 compliance, multi-feed aggregation, scoring models, and analyst-ready reporting — the core technical competencies of a Tier 2–3 SOC or CTI analyst role.*
