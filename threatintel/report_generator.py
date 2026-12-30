"""
report_generator.py — Threat intelligence report generation.

Produces:
  1. HTML report: Executive summary + analyst-ready tables + ASCII charts
  2. JSON report: Machine-readable structured summary

The HTML report is self-contained (no external dependencies) and designed
for distribution to security teams or inclusion in ticketing systems.

Author: Edward Marez
License: MIT
"""

import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from jinja2 import Environment, BaseLoader

from .ioc_types import IOC, IOCType, IOCStatus, ThreatCategory
from .correlator import CorrelationReport


# ---------------------------------------------------------------------------
# HTML Jinja2 template
# ---------------------------------------------------------------------------

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{ title }}</title>
<style>
  :root {
    --bg: #0d1117;
    --surface: #161b22;
    --surface2: #21262d;
    --border: #30363d;
    --text: #c9d1d9;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --critical: #f85149;
    --high: #e3b341;
    --medium: #d29922;
    --low: #3fb950;
    --benign: #8b949e;
    --font: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
    --mono: 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: var(--font); font-size: 14px; line-height: 1.6; }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }

  .header { background: var(--surface); border-bottom: 1px solid var(--border); padding: 20px 40px; }
  .header h1 { font-size: 22px; font-weight: 600; color: #fff; }
  .header .meta { color: var(--text-muted); font-size: 12px; margin-top: 4px; }

  .container { max-width: 1200px; margin: 0 auto; padding: 24px 40px; }

  /* Cards */
  .stats-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 16px; margin-bottom: 32px; }
  .stat-card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }
  .stat-card .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--text-muted); margin-bottom: 6px; }
  .stat-card .value { font-size: 28px; font-weight: 700; color: #fff; }
  .stat-card .sub { font-size: 11px; color: var(--text-muted); margin-top: 4px; }

  /* Sections */
  .section { margin-bottom: 40px; }
  .section-title { font-size: 16px; font-weight: 600; color: #fff; border-bottom: 1px solid var(--border); padding-bottom: 8px; margin-bottom: 16px; }

  /* Tables */
  .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th { background: var(--surface2); color: var(--text-muted); font-weight: 500; padding: 10px 14px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
  td { padding: 8px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: var(--surface2); }
  .mono { font-family: var(--mono); font-size: 12px; }

  /* Score badges */
  .score { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; }
  .score-critical { background: rgba(248,81,73,0.2); color: var(--critical); }
  .score-high { background: rgba(227,179,65,0.2); color: var(--high); }
  .score-medium { background: rgba(210,153,34,0.2); color: var(--medium); }
  .score-low { background: rgba(63,185,80,0.15); color: var(--low); }
  .score-benign { background: rgba(139,148,158,0.15); color: var(--benign); }

  /* Tags */
  .tag { display: inline-block; padding: 1px 6px; border-radius: 3px; font-size: 11px; background: var(--surface2); border: 1px solid var(--border); margin: 1px; white-space: nowrap; }

  /* Distribution bar */
  .dist-bar-wrap { margin: 4px 0; }
  .dist-bar { height: 8px; border-radius: 4px; display: inline-block; min-width: 4px; }

  /* Alert boxes */
  .alert { border-left: 3px solid; padding: 12px 16px; border-radius: 0 6px 6px 0; margin-bottom: 12px; }
  .alert-critical { background: rgba(248,81,73,0.08); border-color: var(--critical); }
  .alert-high { background: rgba(227,179,65,0.08); border-color: var(--high); }
  .alert-info { background: rgba(88,166,255,0.08); border-color: var(--accent); }
  .alert-title { font-weight: 600; font-size: 13px; margin-bottom: 4px; }
  .alert-body { font-size: 12px; color: var(--text-muted); }

  /* MITRE technique pills */
  .technique { display: inline-block; padding: 2px 7px; border-radius: 3px; font-size: 11px; font-family: var(--mono); background: rgba(88,166,255,0.1); color: var(--accent); border: 1px solid rgba(88,166,255,0.2); margin: 1px; }

  /* Footer */
  .footer { text-align: center; padding: 24px; color: var(--text-muted); font-size: 12px; border-top: 1px solid var(--border); margin-top: 48px; }

  /* Donut chart via CSS */
  .type-dist { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
  .type-pill { display: flex; align-items: center; gap: 6px; padding: 4px 10px; background: var(--surface2); border: 1px solid var(--border); border-radius: 20px; font-size: 12px; }
  .type-dot { width: 8px; height: 8px; border-radius: 50%; }
</style>
</head>
<body>

<div class="header">
  <h1>&#x1F6E1; {{ title }}</h1>
  <div class="meta">Generated {{ generated_at }} &nbsp;|&nbsp; ThreatIntel Platform by Edward Marez &nbsp;|&nbsp; {{ stats.total }} IOCs across {{ stats.feeds_ingested }} feed(s)</div>
</div>

<div class="container">

  <!-- KPI Cards -->
  <div class="stats-grid">
    <div class="stat-card">
      <div class="label">Total IOCs</div>
      <div class="value">{{ stats.total }}</div>
      <div class="sub">Active: {{ stats.active }} | Expired: {{ stats.expired }}</div>
    </div>
    <div class="stat-card">
      <div class="label">Critical Risk</div>
      <div class="value" style="color: var(--critical)">{{ score_bands.critical }}</div>
      <div class="sub">Score ≥ 80</div>
    </div>
    <div class="stat-card">
      <div class="label">High Risk</div>
      <div class="value" style="color: var(--high)">{{ score_bands.high }}</div>
      <div class="sub">Score 60–79</div>
    </div>
    <div class="stat-card">
      <div class="label">Feeds Ingested</div>
      <div class="value" style="color: var(--accent)">{{ stats.feeds_ingested }}</div>
      <div class="sub">{{ stats.multi_feed_iocs }} overlap IOCs</div>
    </div>
    <div class="stat-card">
      <div class="label">Avg Score</div>
      <div class="value">{{ stats.avg_reputation_score }}</div>
      <div class="sub">out of 100</div>
    </div>
    <div class="stat-card">
      <div class="label">Campaigns</div>
      <div class="value">{{ campaign_count }}</div>
      <div class="sub">Distinct threat actors</div>
    </div>
  </div>

  <!-- Alerts -->
  {% if critical_iocs %}
  <div class="section">
    <div class="section-title">Critical Indicators — Immediate Analyst Review Required</div>
    {% for ioc in critical_iocs[:10] %}
    <div class="alert alert-critical">
      <div class="alert-title">{{ ioc.ioc_type.upper() }}: <span class="mono">{{ ioc.value }}</span> &nbsp; <span class="score score-critical">{{ ioc.reputation_score }}/100</span></div>
      <div class="alert-body">
        Campaign: {{ ioc.campaign or 'Unattributed' }} &nbsp;|&nbsp;
        Feeds: {{ ioc.feed_sources | join(', ') }} &nbsp;|&nbsp;
        First seen: {{ ioc.first_seen }} &nbsp;|&nbsp;
        Last seen: {{ ioc.last_seen }}
        {% if ioc.mitre_techniques %}
        <br>ATT&amp;CK: {% for t in ioc.mitre_techniques %}<span class="technique">{{ t }}</span>{% endfor %}
        {% endif %}
      </div>
    </div>
    {% endfor %}
    {% if critical_iocs | length > 10 %}
    <div class="alert alert-info"><div class="alert-body">... and {{ (critical_iocs | length) - 10 }} more critical IOCs — see full table below.</div></div>
    {% endif %}
  </div>
  {% endif %}

  <!-- IOC Type Distribution -->
  <div class="section">
    <div class="section-title">IOC Type Distribution</div>
    <div class="type-dist">
      {% for type_name, count in type_distribution.items() %}
      <div class="type-pill">
        <div class="type-dot" style="background: {{ type_colors.get(type_name, '#8b949e') }}"></div>
        <strong>{{ type_name.upper() }}</strong>: {{ count }}
      </div>
      {% endfor %}
    </div>
  </div>

  <!-- Correlation Clusters -->
  {% if correlation_clusters %}
  <div class="section">
    <div class="section-title">Correlation Clusters ({{ correlation_clusters | length }} identified)</div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Cluster ID</th>
            <th>Method</th>
            <th>IOCs</th>
            <th>Feeds</th>
            <th>Campaigns</th>
            <th>Avg Score</th>
            <th>ATT&amp;CK</th>
            <th>Notes</th>
          </tr>
        </thead>
        <tbody>
          {% for cluster in correlation_clusters[:20] %}
          <tr>
            <td class="mono">{{ cluster.cluster_id }}</td>
            <td><span class="tag">{{ cluster.method.replace('_', ' ') }}</span></td>
            <td>{{ cluster.ioc_count }}</td>
            <td>{{ cluster.feed_count }}</td>
            <td>{% for c in cluster.campaigns %}<span class="tag">{{ c }}</span>{% endfor %}</td>
            <td>
              {% if cluster.avg_reputation_score >= 80 %}
              <span class="score score-critical">{{ "%.0f"|format(cluster.avg_reputation_score) }}</span>
              {% elif cluster.avg_reputation_score >= 60 %}
              <span class="score score-high">{{ "%.0f"|format(cluster.avg_reputation_score) }}</span>
              {% elif cluster.avg_reputation_score >= 40 %}
              <span class="score score-medium">{{ "%.0f"|format(cluster.avg_reputation_score) }}</span>
              {% else %}
              <span class="score score-low">{{ "%.0f"|format(cluster.avg_reputation_score) }}</span>
              {% endif %}
            </td>
            <td>{% for t in cluster.mitre_techniques[:3] %}<span class="technique">{{ t }}</span>{% endfor %}</td>
            <td style="font-size: 12px; color: var(--text-muted)">{{ cluster.notes[:120] }}{% if cluster.notes | length > 120 %}...{% endif %}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

  <!-- Top IOCs Table -->
  <div class="section">
    <div class="section-title">Top IOCs by Reputation Score</div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>IOC Value</th>
            <th>Type</th>
            <th>Score</th>
            <th>Campaign</th>
            <th>Feeds</th>
            <th>ATT&amp;CK Techniques</th>
            <th>Tags</th>
            <th>Last Seen</th>
          </tr>
        </thead>
        <tbody>
          {% for ioc in top_iocs %}
          <tr>
            <td style="color: var(--text-muted)">{{ loop.index }}</td>
            <td class="mono">{{ ioc.value }}</td>
            <td><span class="tag">{{ ioc.ioc_type }}</span></td>
            <td>
              {% if ioc.reputation_score >= 80 %}
              <span class="score score-critical">{{ ioc.reputation_score }}</span>
              {% elif ioc.reputation_score >= 60 %}
              <span class="score score-high">{{ ioc.reputation_score }}</span>
              {% elif ioc.reputation_score >= 40 %}
              <span class="score score-medium">{{ ioc.reputation_score }}</span>
              {% else %}
              <span class="score score-low">{{ ioc.reputation_score }}</span>
              {% endif %}
            </td>
            <td>{{ ioc.campaign or '—' }}</td>
            <td style="font-size: 12px">{{ ioc.feed_sources | join(', ') }}</td>
            <td>{% for t in ioc.mitre_techniques[:3] %}<span class="technique">{{ t }}</span>{% endfor %}</td>
            <td>{% for tag in ioc.tags[:4] %}<span class="tag">{{ tag }}</span>{% endfor %}</td>
            <td style="font-size: 12px; white-space: nowrap">{{ ioc.last_seen }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>

  <!-- MITRE ATT&CK Coverage -->
  {% if mitre_summary %}
  <div class="section">
    <div class="section-title">MITRE ATT&amp;CK Technique Coverage</div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Technique ID</th>
            <th>Name</th>
            <th>Tactic</th>
            <th>IOC Count</th>
            <th>ATT&amp;CK Link</th>
          </tr>
        </thead>
        <tbody>
          {% for tech in mitre_summary %}
          <tr>
            <td><span class="technique">{{ tech.id }}</span></td>
            <td>{{ tech.name }}</td>
            <td><span class="tag">{{ tech.tactic }}</span></td>
            <td>{{ tech.count }}</td>
            <td><a href="{{ tech.url }}" target="_blank">&#x1F517; attack.mitre.org</a></td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
  {% endif %}

  <!-- Feed Inventory -->
  <div class="section">
    <div class="section-title">Feed Inventory</div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Feed ID</th>
            <th>Format</th>
            <th>IOC Count</th>
            <th>Confidence</th>
            <th>TTL (days)</th>
            <th>Ingested At</th>
            <th>Campaign</th>
          </tr>
        </thead>
        <tbody>
          {% for feed in feed_inventory %}
          <tr>
            <td class="mono">{{ feed.feed_id }}</td>
            <td><span class="tag">{{ feed.fmt }}</span></td>
            <td>{{ feed.ioc_count }}</td>
            <td>{{ '★' * feed.confidence }}{{ '☆' * (5 - feed.confidence) }}</td>
            <td>{{ feed.ttl_days }}</td>
            <td style="font-size: 12px">{{ feed.ingested_at or '—' }}</td>
            <td>{{ feed.campaign or '—' }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>

</div>

<div class="footer">
  ThreatIntel Platform &mdash; Threat Intelligence Aggregator &amp; IOC Enrichment &mdash; Author: Edward Marez &mdash; MIT License<br>
  Report generated {{ generated_at }}
</div>

</body>
</html>"""


# ---------------------------------------------------------------------------
# ReportGenerator class
# ---------------------------------------------------------------------------

class ReportGenerator:
    """
    Generates HTML and JSON threat intelligence reports.

    Usage
    -----
    reporter = ReportGenerator()

    # HTML report
    reporter.generate_html(
        iocs=enriched_iocs,
        feed_inventory=mgr.get_feed_inventory(),
        stats=mgr.statistics(),
        output_dir="./report",
        correlation_report=corr_report,
    )

    # JSON report
    reporter.generate_json(iocs, stats, output_path="report.json")
    """

    def __init__(self, title: str = "ThreatIntel — Threat Intelligence Report"):
        self.title = title
        self._env = Environment(loader=BaseLoader(), autoescape=True)

    def generate_html(
        self,
        iocs: List[IOC],
        feed_inventory: List[Dict],
        stats: Dict[str, Any],
        output_dir: str = "./report",
        correlation_report: Optional[CorrelationReport] = None,
        filename: str = "threat_report.html",
    ) -> str:
        """
        Generate a self-contained HTML threat report.

        Parameters
        ----------
        iocs : list of IOC
            Enriched IOC list (all statuses).
        feed_inventory : list of dict
            From FeedManager.get_feed_inventory().
        stats : dict
            From FeedManager.statistics().
        output_dir : str
            Directory to write the report to.
        correlation_report : CorrelationReport, optional
            Correlation analysis results.
        filename : str
            Output filename.

        Returns
        -------
        str
            Absolute path to the generated HTML file.
        """
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        output_path = str(Path(output_dir) / filename)

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        # Compute score bands
        score_bands = {
            "critical": sum(1 for ioc in iocs if ioc.reputation_score >= 80),
            "high": sum(1 for ioc in iocs if 60 <= ioc.reputation_score < 80),
            "medium": sum(1 for ioc in iocs if 40 <= ioc.reputation_score < 60),
            "low": sum(1 for ioc in iocs if 20 <= ioc.reputation_score < 40),
            "benign": sum(1 for ioc in iocs if ioc.reputation_score < 20),
        }

        # Type distribution
        type_distribution = {}
        for ioc in iocs:
            k = ioc.ioc_type.value
            type_distribution[k] = type_distribution.get(k, 0) + 1

        type_colors = {
            "ipv4": "#58a6ff", "ipv6": "#388bfd",
            "domain": "#3fb950", "url": "#d29922",
            "md5": "#f85149", "sha1": "#e3b341", "sha256": "#bc8cff",
            "email": "#79c0ff", "unknown": "#8b949e",
        }

        # Top IOCs by score
        top_iocs = sorted(iocs, key=lambda i: -i.reputation_score)[:50]
        critical_iocs = [i for i in top_iocs if i.reputation_score >= 80]

        # MITRE technique summary
        tech_counts: Dict[str, int] = {}
        for ioc in iocs:
            for t in ioc.mitre_techniques:
                tech_counts[t] = tech_counts.get(t, 0) + 1

        mitre_summary = []
        if tech_counts:
            from .mitre_mapper import MITRE_TECHNIQUE_CATALOG
            for tech_id, count in sorted(tech_counts.items(), key=lambda x: -x[1]):
                tech = MITRE_TECHNIQUE_CATALOG.get(tech_id, {})
                mitre_summary.append({
                    "id": tech_id,
                    "name": tech.get("name", tech_id),
                    "tactic": tech.get("tactic", "Unknown"),
                    "count": count,
                    "url": f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}",
                })

        # Campaign count
        campaign_count = len({ioc.campaign for ioc in iocs if ioc.campaign})

        # Correlation clusters
        correlation_clusters = []
        if correlation_report:
            correlation_clusters = [c.to_dict() for c in correlation_report.clusters[:30]]

        # Prepare IOC dicts for template
        def prep_ioc(ioc: IOC) -> Dict:
            return {
                "value": ioc.value,
                "ioc_type": ioc.ioc_type.value,
                "reputation_score": ioc.reputation_score,
                "campaign": ioc.campaign,
                "feed_sources": ioc.feed_sources,
                "tags": ioc.tags[:6],
                "mitre_techniques": ioc.mitre_techniques[:5],
                "first_seen": ioc.first_seen.strftime("%Y-%m-%d") if ioc.first_seen else "—",
                "last_seen": ioc.last_seen.strftime("%Y-%m-%d") if ioc.last_seen else "—",
            }

        template = self._env.from_string(HTML_TEMPLATE)
        html = template.render(
            title=self.title,
            generated_at=now,
            stats=stats,
            score_bands=score_bands,
            type_distribution=type_distribution,
            type_colors=type_colors,
            top_iocs=[prep_ioc(i) for i in top_iocs],
            critical_iocs=[prep_ioc(i) for i in critical_iocs],
            mitre_summary=mitre_summary,
            feed_inventory=feed_inventory,
            correlation_clusters=correlation_clusters,
            campaign_count=campaign_count,
        )

        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html)

        return output_path

    def generate_json(
        self,
        iocs: List[IOC],
        stats: Dict[str, Any],
        output_path: str,
        correlation_report: Optional[CorrelationReport] = None,
        feed_inventory: Optional[List[Dict]] = None,
    ) -> str:
        """
        Generate a machine-readable JSON threat intelligence report.

        Returns the output path.
        """
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)

        # Score bands
        score_bands = {
            "critical": sum(1 for ioc in iocs if ioc.reputation_score >= 80),
            "high": sum(1 for ioc in iocs if 60 <= ioc.reputation_score < 80),
            "medium": sum(1 for ioc in iocs if 40 <= ioc.reputation_score < 60),
            "low": sum(1 for ioc in iocs if 20 <= ioc.reputation_score < 40),
            "benign": sum(1 for ioc in iocs if ioc.reputation_score < 20),
        }

        # MITRE technique summary
        tech_counts: Dict[str, int] = {}
        for ioc in iocs:
            for t in ioc.mitre_techniques:
                tech_counts[t] = tech_counts.get(t, 0) + 1

        report = {
            "report_title": self.title,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "generator": "ThreatIntel Platform by Edward Marez",
            "version": "1.0.0",
            "summary": {
                **stats,
                "score_bands": score_bands,
                "campaign_count": len({ioc.campaign for ioc in iocs if ioc.campaign}),
                "mitre_technique_count": len(tech_counts),
            },
            "feed_inventory": feed_inventory or [],
            "top_iocs": [
                ioc.to_dict()
                for ioc in sorted(iocs, key=lambda i: -i.reputation_score)[:100]
            ],
            "mitre_coverage": [
                {"technique_id": tid, "count": cnt}
                for tid, cnt in sorted(tech_counts.items(), key=lambda x: -x[1])
            ],
            "correlation": correlation_report.to_dict() if correlation_report else None,
        }

        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)

        return output_path
