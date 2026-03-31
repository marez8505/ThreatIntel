"""
main.py — ThreatIntel CLI entry point.

Commands:
  ingest    Parse and display IOCs from a feed file
  enrich    Enrich a single IOC value
  correlate Run correlation analysis across all feeds in a directory
  report    Generate HTML/JSON report from feeds in a directory
  export    Export enriched IOCs as STIX 2.1, CSV, or JSON
  demo      Full end-to-end demo using sample feeds

Usage:
  python -m threatintel ingest --feed feeds/sample_feed_1.csv --type csv --confidence 4
  python -m threatintel enrich --ioc 185.220.101.47 --type ip
  python -m threatintel correlate --feeds-dir feeds/ --output correlations.json
  python -m threatintel report --feeds-dir feeds/ --format html --output ./report/
  python -m threatintel export --feeds-dir feeds/ --format stix --output export.json
  python -m threatintel demo

Author: Edward Marez
License: MIT
"""

import argparse
import json
import os
import sys
from pathlib import Path


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="threatintel",
        description=(
            "ThreatIntel — Threat Intelligence Aggregator and IOC Enrichment Platform\n"
            "Author: Edward Marez | License: MIT"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s ingest --feed feeds/sample_feed_1.csv --type csv --confidence 4
  %(prog)s enrich --ioc 185.220.101.47 --type ip
  %(prog)s correlate --feeds-dir feeds/ --output correlations.json
  %(prog)s report --feeds-dir feeds/ --format html --output ./report/
  %(prog)s export --feeds-dir feeds/ --format stix --output export.json
  %(prog)s demo
""",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="<command>")
    subparsers.required = True

    # -- ingest ---------------------------------------------------------------
    ingest_p = subparsers.add_parser(
        "ingest",
        help="Parse and display IOCs from a feed file",
        description="Ingest an IOC feed and display parsed indicators.",
    )
    ingest_p.add_argument("--feed", required=True, metavar="FILE", help="Path to feed file")
    ingest_p.add_argument(
        "--type", dest="fmt", metavar="FORMAT",
        choices=["csv", "json", "stix", "text", "openioc"],
        help="Force feed format (auto-detected if omitted)",
    )
    ingest_p.add_argument("--confidence", type=int, default=3, metavar="N",
                          help="Feed confidence rating 1-5 (default: 3)")
    ingest_p.add_argument("--campaign", metavar="NAME",
                          help="Campaign name for this feed")
    ingest_p.add_argument("--limit", type=int, default=20, metavar="N",
                          help="Max IOCs to display (default: 20)")
    ingest_p.add_argument("--enrich", action="store_true",
                          help="Enrich and score parsed IOCs before displaying")

    # -- enrich ---------------------------------------------------------------
    enrich_p = subparsers.add_parser(
        "enrich",
        help="Enrich a single IOC value with context",
        description="Enrich a single IOC and display full analysis.",
    )
    enrich_p.add_argument("--ioc", required=True, metavar="VALUE", help="IOC value to enrich")
    enrich_p.add_argument(
        "--type", dest="ioc_type", metavar="TYPE",
        choices=["ip", "ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"],
        help="Override auto-detected IOC type",
    )
    enrich_p.add_argument("--campaign", metavar="NAME", help="Campaign context")
    enrich_p.add_argument("--feed", metavar="FEED_ID", default="cli",
                          help="Feed source label (default: cli)")
    enrich_p.add_argument("--json", dest="output_json", action="store_true",
                          help="Output as JSON")

    # -- correlate ------------------------------------------------------------
    corr_p = subparsers.add_parser(
        "correlate",
        help="Correlate IOCs across multiple feeds",
        description="Run cross-feed correlation analysis on all feeds in a directory.",
    )
    corr_p.add_argument("--feeds-dir", required=True, metavar="DIR",
                        help="Directory containing feed files")
    corr_p.add_argument("--output", metavar="FILE", default="correlations.json",
                        help="Output JSON file (default: correlations.json)")
    corr_p.add_argument("--confidence", type=int, default=3,
                        help="Default feed confidence 1-5")
    corr_p.add_argument("--min-cluster-size", type=int, default=2,
                        help="Minimum IOCs per correlation cluster (default: 2)")

    # -- report ---------------------------------------------------------------
    report_p = subparsers.add_parser(
        "report",
        help="Generate a threat intelligence report",
        description="Generate HTML or JSON threat report from feeds in a directory.",
    )
    report_p.add_argument("--feeds-dir", required=True, metavar="DIR",
                          help="Directory containing feed files")
    report_p.add_argument("--format", choices=["html", "json", "both"], default="html",
                          help="Report format (default: html)")
    report_p.add_argument("--output", metavar="PATH", default="./report",
                          help="Output directory (HTML) or file path (JSON)")
    report_p.add_argument("--confidence", type=int, default=3,
                          help="Default feed confidence 1-5")
    report_p.add_argument("--title", default="ThreatIntel — Threat Intelligence Report",
                          help="Report title")

    # -- export ---------------------------------------------------------------
    export_p = subparsers.add_parser(
        "export",
        help="Export enriched IOCs to STIX 2.1, CSV, or JSON",
        description="Process feeds and export enriched IOCs in specified format.",
    )
    export_p.add_argument("--feeds-dir", required=True, metavar="DIR",
                          help="Directory containing feed files")
    export_p.add_argument("--format", choices=["stix", "csv", "json"], default="stix",
                          help="Export format (default: stix)")
    export_p.add_argument("--output", metavar="FILE", default="export.json",
                          help="Output file path")
    export_p.add_argument("--confidence", type=int, default=3,
                          help="Default feed confidence 1-5")
    export_p.add_argument("--active-only", action="store_true",
                          help="Export only active (non-expired) IOCs")

    # -- demo -----------------------------------------------------------------
    demo_p = subparsers.add_parser(
        "demo",
        help="Run a full end-to-end demo with sample feeds",
        description=(
            "Run the complete ThreatIntel pipeline on the sample feeds:\n"
            "  1. Ingest all sample feeds\n"
            "  2. Enrich and score all IOCs\n"
            "  3. Map MITRE ATT&CK techniques\n"
            "  4. Run correlation analysis\n"
            "  5. Generate an HTML + JSON report\n"
            "  6. Export as STIX 2.1"
        ),
    )
    demo_p.add_argument("--feeds-dir", metavar="DIR", default="feeds",
                        help="Feed directory (default: feeds/)")
    demo_p.add_argument("--output-dir", metavar="DIR", default="demo_output",
                        help="Output directory for reports/exports (default: demo_output/)")

    args = parser.parse_args()

    # Dispatch
    if args.command == "ingest":
        cmd_ingest(args)
    elif args.command == "enrich":
        cmd_enrich(args)
    elif args.command == "correlate":
        cmd_correlate(args)
    elif args.command == "report":
        cmd_report(args)
    elif args.command == "export":
        cmd_export(args)
    elif args.command == "demo":
        cmd_demo(args)
    else:
        parser.print_help()
        sys.exit(1)


# ---------------------------------------------------------------------------
# Command implementations
# ---------------------------------------------------------------------------

def cmd_ingest(args) -> None:
    """Ingest a single feed file and display parsed IOCs."""
    from .utils import print_header, print_success, print_error, print_info, C
    from .ioc_parser import parse_feed
    from .enrichment_engine import EnrichmentEngine
    from .reputation_scorer import ReputationScorer
    from .mitre_mapper import MitreMapper

    print_header(f"Ingest: {args.feed}")

    try:
        result = parse_feed(
            path=args.feed,
            fmt=args.fmt,
            confidence=args.confidence,
            campaign=getattr(args, "campaign", None),
        )
    except Exception as exc:
        print_error(f"Failed to parse feed: {exc}")
        sys.exit(1)

    iocs = result.iocs
    print_success(f"Parsed {len(iocs)} IOCs from '{result.feed_id}' ({result.metadata.get('format', '?')})")

    if args.enrich:
        print_info("Enriching and scoring...")
        engine = EnrichmentEngine()
        mapper = MitreMapper()
        scorer = ReputationScorer()
        for ioc in iocs:
            engine.enrich(ioc)
            mapper.map_and_assign(ioc)
            scorer.score(ioc)

    # Display top N
    display_iocs = sorted(iocs, key=lambda i: -i.reputation_score)[: args.limit]

    print(f"\n  {'VALUE':<42} {'TYPE':<10} {'SCORE':>6}  {'CAMPAIGN':<20}")
    print(f"  {'─' * 42} {'─' * 10} {'─' * 6}  {'─' * 20}")
    for ioc in display_iocs:
        from .utils import score_color, score_label, C
        color = score_color(ioc.reputation_score) if args.enrich else ""
        reset = C.RESET if args.enrich else ""
        campaign = (ioc.campaign or "—")[:20]
        score_str = f"{color}{ioc.reputation_score:>3}{reset}" if args.enrich else "  —"
        print(f"  {ioc.value:<42} {ioc.ioc_type.value:<10} {score_str}   {campaign}")

    if len(iocs) > args.limit:
        print(f"\n  {C.GRAY}... and {len(iocs) - args.limit} more IOCs{C.RESET}")

    print(f"\n  Feed metadata: {json.dumps(result.metadata, indent=4, default=str)}")


def cmd_enrich(args) -> None:
    """Enrich a single IOC and display full analysis."""
    from .utils import print_header, print_ioc_summary, print_error, C
    from .ioc_types import IOC, IOCType, detect_ioc_type
    from .enrichment_engine import EnrichmentEngine
    from .reputation_scorer import ReputationScorer
    from .mitre_mapper import MitreMapper

    print_header(f"Enrich: {args.ioc}")

    # Determine IOC type
    type_map = {
        "ip": None, "ipv4": IOCType.IPV4, "ipv6": IOCType.IPV6,
        "domain": IOCType.DOMAIN, "url": IOCType.URL,
        "md5": IOCType.MD5, "sha1": IOCType.SHA1, "sha256": IOCType.SHA256,
        "email": IOCType.EMAIL,
    }
    ioc_type = None
    if args.ioc_type:
        ioc_type = type_map.get(args.ioc_type)

    ioc = IOC(
        value=args.ioc,
        ioc_type=ioc_type or detect_ioc_type(args.ioc),
        feed_sources=[args.feed],
        campaign=getattr(args, "campaign", None),
    )

    if ioc.ioc_type == IOCType.UNKNOWN:
        print_error(f"Cannot determine IOC type for: {args.ioc!r}")
        sys.exit(1)

    engine = EnrichmentEngine()
    mapper = MitreMapper()
    scorer = ReputationScorer()

    engine.enrich(ioc)
    mapper.map_and_assign(ioc)
    scorer.score(ioc)

    if getattr(args, "output_json", False):
        print(json.dumps(ioc.to_dict(), indent=2, default=str))
    else:
        print_ioc_summary(ioc)


def cmd_correlate(args) -> None:
    """Run correlation analysis across feeds."""
    from .utils import print_header, print_success, print_info, print_error, run_full_pipeline, C
    from .correlator import Correlator

    print_header("Correlation Analysis")

    try:
        pipeline = run_full_pipeline(
            args.feeds_dir,
            confidence=args.confidence,
            verbose=True,
        )
    except Exception as exc:
        print_error(f"Pipeline failed: {exc}")
        sys.exit(1)

    iocs = pipeline["iocs"]
    correlator = Correlator(min_cluster_size=args.min_cluster_size)
    report = correlator.correlate(iocs)

    print_success(f"Found {report.summary['total_clusters']} correlation clusters")
    print_info(f"Overlapping IOCs (in 2+ feeds): {report.summary['overlapping_ioc_count']}")

    if report.clusters:
        print(f"\n  {'CLUSTER':<12} {'METHOD':<22} {'IOCs':>5} {'FEEDS':>6} {'AVG SCORE':>10}  CAMPAIGNS")
        print(f"  {'─' * 12} {'─' * 22} {'─' * 5} {'─' * 6} {'─' * 10}  {'─' * 24}")
        for cluster in report.clusters[:15]:
            campaigns = ", ".join(sorted(cluster.campaigns)[:2]) or "—"
            print(
                f"  {cluster.cluster_id:<12} {cluster.method:<22} "
                f"{cluster.ioc_count:>5} {cluster.feed_count:>6} "
                f"{cluster.avg_reputation_score:>10.1f}  {campaigns}"
            )

    # Feed overlap matrix
    print(f"\n  {C.BOLD}Feed Overlap Matrix:{C.RESET}")
    matrix = report.feed_overlap_matrix
    feeds = sorted(matrix.keys())
    if feeds:
        header = "  " + " " * 24 + "  ".join(f"{f[:12]:<12}" for f in feeds)
        print(header)
        for f_a in feeds:
            row = f"  {f_a[:24]:<24}"
            for f_b in feeds:
                val = matrix[f_a].get(f_b, 0)
                row += f"  {val:<12}"
            print(row)

    # Save
    report.save(args.output)
    print_success(f"Correlation report saved to: {args.output}")


def cmd_report(args) -> None:
    """Generate threat report."""
    from .utils import print_header, print_success, print_error, run_full_pipeline
    from .report_generator import ReportGenerator

    print_header("Threat Intelligence Report Generation")

    try:
        pipeline = run_full_pipeline(
            args.feeds_dir,
            confidence=args.confidence,
            verbose=True,
        )
    except Exception as exc:
        print_error(f"Pipeline failed: {exc}")
        sys.exit(1)

    mgr = pipeline["feed_manager"]
    iocs = pipeline["iocs"]
    corr_report = pipeline["correlation_report"]
    stats = pipeline["stats"]

    reporter = ReportGenerator(title=args.title)
    output = args.output

    if args.format in ("html", "both"):
        html_dir = output if args.format == "html" else str(Path(output) / "html")
        html_path = reporter.generate_html(
            iocs=iocs,
            feed_inventory=mgr.get_feed_inventory(),
            stats=stats,
            output_dir=html_dir,
            correlation_report=corr_report,
        )
        print_success(f"HTML report: {html_path}")

    if args.format in ("json", "both"):
        json_path = (
            str(Path(output) / "threat_report.json")
            if args.format == "both"
            else (output if output.endswith(".json") else str(Path(output) / "threat_report.json"))
        )
        reporter.generate_json(
            iocs=iocs,
            stats=stats,
            output_path=json_path,
            correlation_report=corr_report,
            feed_inventory=mgr.get_feed_inventory(),
        )
        print_success(f"JSON report: {json_path}")


def cmd_export(args) -> None:
    """Export enriched IOCs."""
    from .utils import print_header, print_success, print_error, run_full_pipeline
    from .stix_processor import STIXProcessor

    print_header(f"Export: {args.format.upper()}")

    try:
        pipeline = run_full_pipeline(
            args.feeds_dir,
            confidence=args.confidence,
            verbose=True,
        )
    except Exception as exc:
        print_error(f"Pipeline failed: {exc}")
        sys.exit(1)

    mgr = pipeline["feed_manager"]
    iocs = pipeline["iocs"] if not args.active_only else mgr.get_active_iocs()

    output = args.output

    if args.format == "stix":
        processor = STIXProcessor()
        bundle = processor.generate_bundle(
            iocs,
            include_malware=True,
            include_attack_patterns=True,
        )
        is_valid, errors = processor.validate_bundle(bundle)
        if not is_valid:
            for err in errors:
                from .utils import print_warning
                print_warning(f"Validation: {err}")
        processor.save_bundle(bundle, output)
        print_success(f"STIX 2.1 bundle exported to: {output}")
        print_success(f"  Objects: {len(bundle['objects'])}")
        print_success(f"  Valid: {is_valid}")

    elif args.format == "csv":
        mgr.export_csv(output)
        print_success(f"CSV exported to: {output}")

    elif args.format == "json":
        mgr.export_json(output)
        print_success(f"JSON exported to: {output}")


def cmd_demo(args) -> None:
    """Full end-to-end demo."""
    from .utils import (
        print_header, print_success, print_info, print_error,
        print_warning, print_statistics, C,
        run_full_pipeline,
    )
    from .report_generator import ReportGenerator
    from .stix_processor import STIXProcessor

    feeds_dir = args.feeds_dir
    output_dir = args.output_dir

    # Verify sample feeds exist
    feeds_path = Path(feeds_dir)
    if not feeds_path.exists():
        print_error(f"Feeds directory not found: {feeds_dir}")
        print_info("Run from the ThreatIntel/ project root directory.")
        sys.exit(1)

    print_header("ThreatIntel Demo — Full Pipeline")
    print_info("Author: Edward Marez | License: MIT")
    print_info(f"Using feeds from: {feeds_dir}")
    print_info(f"Output directory: {output_dir}")
    print()

    # Step 1: Run the pipeline
    try:
        pipeline = run_full_pipeline(
            feeds_dir=feeds_dir,
            confidence=3,
            verbose=True,
        )
    except Exception as exc:
        print_error(f"Pipeline failed: {exc}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

    mgr = pipeline["feed_manager"]
    iocs = pipeline["iocs"]
    corr_report = pipeline["correlation_report"]
    stats = pipeline["stats"]

    # Step 2: Display sample enriched IOCs
    print_header("Sample Enriched IOCs (Top 10 by Score)")
    from .utils import print_ioc_summary
    top_10 = sorted(iocs, key=lambda i: -i.reputation_score)[:10]
    for ioc in top_10:
        print_ioc_summary(ioc)

    # Step 3: Correlation summary
    print_header("Correlation Analysis Summary")
    print_info(f"Clusters found: {corr_report.summary['total_clusters']}")
    print_info(f"Overlapping IOCs: {corr_report.summary['overlapping_ioc_count']}")
    print_info(f"Campaigns: {corr_report.summary['campaigns_represented']}")

    if corr_report.clusters:
        top_cluster = corr_report.clusters[0]
        print_info(f"Top cluster: {top_cluster.cluster_id} ({top_cluster.method})")
        print_info(f"  IOCs: {top_cluster.ioc_count}, Score: {top_cluster.avg_reputation_score:.1f}")
        print_info(f"  {top_cluster.notes[:100]}...")

    # Step 4: Save correlation report
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    corr_path = str(Path(output_dir) / "correlations.json")
    corr_report.save(corr_path)
    print_success(f"Correlation report saved: {corr_path}")

    # Step 5: Generate reports
    print_header("Report Generation")
    reporter = ReportGenerator()

    html_path = reporter.generate_html(
        iocs=iocs,
        feed_inventory=mgr.get_feed_inventory(),
        stats=stats,
        output_dir=output_dir,
        correlation_report=corr_report,
        filename="threat_report.html",
    )
    print_success(f"HTML report: {html_path}")

    json_path = reporter.generate_json(
        iocs=iocs,
        stats=stats,
        output_path=str(Path(output_dir) / "threat_report.json"),
        correlation_report=corr_report,
        feed_inventory=mgr.get_feed_inventory(),
    )
    print_success(f"JSON report: {json_path}")

    # Step 6: STIX export
    print_header("STIX 2.1 Export")
    processor = STIXProcessor()
    bundle = processor.generate_bundle(iocs, include_malware=True, include_attack_patterns=True)
    is_valid, errors = processor.validate_bundle(bundle)

    stix_path = str(Path(output_dir) / "export_stix.json")
    processor.save_bundle(bundle, stix_path)
    print_success(f"STIX bundle: {stix_path}")
    print_success(f"  Objects: {len(bundle['objects'])}")
    print_success(f"  Valid STIX 2.1: {is_valid}")
    if errors:
        for err in errors[:3]:
            print_warning(f"  Validation warning: {err}")

    # Step 7: Final summary
    print_header("Demo Complete")
    print_statistics(stats)
    print()
    print_success("All pipeline stages completed successfully.")
    print()
    print_info(f"Outputs in: {output_dir}/")
    print_info(f"  threat_report.html  — HTML threat report (open in browser)")
    print_info(f"  threat_report.json  — Machine-readable report")
    print_info(f"  correlations.json   — Correlation analysis")
    print_info(f"  export_stix.json    — STIX 2.1 bundle")
    print()
    print(f"  {C.BOLD}ThreatIntel by Edward Marez — MIT License{C.RESET}")


if __name__ == "__main__":
    main()
