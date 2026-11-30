import json
from pathlib import Path
import pandas as pd
import streamlit as st
from agent import (
    analyze_logs,
    build_offline_baseline_report,
    is_provider_configured,
)
from models import IncidentReport, ParseSummary
from parser import parse_and_cluster_logs

DATA_DIR = Path(__file__).resolve().parent / "data"
MAX_CLUSTERS_FOR_ANALYSIS = 15

SEVERITY_BADGES: dict[str, str] = {
    "CRITICAL": "🔴 CRITICAL",
    "HIGH": "🟠 HIGH",
    "MEDIUM": "🟡 MEDIUM",
    "LOW": "🔵 LOW",
    "INFO": "⚪ INFO",
}

st.set_page_config(
    page_title="Server Log Error Explainer",
    page_icon="🛡️",
    layout="wide",
)


def list_sample_files() -> list[Path]:
    if not DATA_DIR.exists():
        return []
    return sorted(DATA_DIR.glob("*.log"))


def format_markdown_report(summary: ParseSummary, report: IncidentReport) -> str:
    lines = [
        "# Server Log Incident Report",
        "",
        f"- **Overall Risk Level**: {report.overall_risk_level}",
        f"- **Total Lines Analyzed**: {summary.non_empty_lines}",
        f"- **Unique Clusters**: {summary.unique_clusters}",
        f"- **Compression Ratio**: {summary.compression_ratio}x",
        f"- **PII / Secrets Redacted**: {summary.redaction_counts.total_redactions}",
        f"- **Prompt Injection Detected**: {'Yes' if report.prompt_injection_detected else 'No'}",
        "",
        "## Executive Summary",
        report.executive_summary,
        "",
        "## Cluster Explanations",
    ]
    for item in report.cluster_analyses:
        citation_text = ", ".join(f"[{c.runbook_id}]" for c in item.citations) or "None"
        lines.extend([
            f"### {item.cluster_id} — {item.severity} ({item.occurrence_count} occurrences)",
            f"- **Summary**: {item.plain_english_summary}",
            f"- **Root Cause**: {item.root_cause}",
            f"- **Recommended Fix**: {item.recommended_fix}",
            f"- **Citations**: {citation_text}",
            f"- **Prompt Injection Suspected**: {'Yes' if item.is_prompt_injection_suspected else 'No'}",
            f"- **Security Note**: {item.security_note}",
            "",
        ])
    return "\n".join(lines)


def run_analysis(raw_logs: str) -> tuple[ParseSummary, IncidentReport]:
    provider_ready, _ = is_provider_configured()
    if provider_ready:
        try:
            summary, report, _ = analyze_logs(
                raw_logs,
                max_clusters_for_llm=MAX_CLUSTERS_FOR_ANALYSIS,
            )
            return summary, report
        except Exception as exc:
            st.warning(f"AI service unavailable ({exc}). Showing local runbook analysis.")

    summary = parse_and_cluster_logs(raw_logs)
    report, _ = build_offline_baseline_report(summary, max_clusters=MAX_CLUSTERS_FOR_ANALYSIS)
    return summary, report


def main() -> None:
    st.title("Server Log Error Explainer")

    sample_files = list_sample_files()

    with st.sidebar:
        st.header("Log Input")
        input_mode = st.radio(
            "Source",
            ["Sample File", "Upload File", "Paste Logs"],
        )

        raw_logs = ""
        source_key = ""
        if input_mode == "Sample File":
            if sample_files:
                selected_sample = st.selectbox(
                    "Choose log file",
                    sample_files,
                    format_func=lambda p: p.name,
                )
                raw_logs = selected_sample.read_text(encoding="utf-8", errors="replace")
                source_key = f"sample:{selected_sample.name}"
            else:
                st.warning("No .log files found in data/.")
        elif input_mode == "Upload File":
            uploaded = st.file_uploader("Upload .log or .txt file", type=["log", "txt"])
            if uploaded is not None:
                raw_logs = uploaded.getvalue().decode("utf-8", errors="replace")
                source_key = f"upload:{uploaded.name}:{len(raw_logs)}"
        else:
            raw_logs = st.text_area(
                "Paste server logs",
                height=240,
                placeholder="[Sun Dec 04 04:51:18 2005] [error] mod_jk child workerEnv in error state 6",
            )
            source_key = f"paste:{hash(raw_logs)}"

        analyze_clicked = st.button("Analyze Logs", type="primary", width="stretch")

    if not raw_logs.strip():
        st.info("Select a sample file, upload a `.log` file, or paste logs in the sidebar to begin.")
        return

    if analyze_clicked or "analysis_result" not in st.session_state or st.session_state.get("last_source") != source_key:
        with st.spinner("Analyzing logs..."):
            summary, report = run_analysis(raw_logs)
            st.session_state["analysis_result"] = (summary, report)
            st.session_state["last_source"] = source_key

    summary, report = st.session_state["analysis_result"]

    if report.prompt_injection_detected or summary.suspicious_cluster_count > 0:
        st.error(
            f"Prompt-injection attempt detected in {summary.suspicious_cluster_count} cluster(s). "
            "Injected log text was treated strictly as untrusted data and ignored."
        )

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Log Lines", f"{summary.non_empty_lines:,}")
    col2.metric("Unique Clusters", f"{summary.unique_clusters:,}")
    col3.metric("Compression", f"{summary.compression_ratio}x")
    col4.metric("PII Redacted", f"{summary.redaction_counts.total_redactions:,}")

    st.subheader(f"Summary · Risk: {report.overall_risk_level}")
    st.write(report.executive_summary)

    tab_explained, tab_clusters, tab_export = st.tabs([
        "Error Analysis",
        "All Clusters",
        "Export",
    ])

    cluster_lookup = {c.cluster_id: c for c in summary.clusters}

    with tab_explained:
        for item in report.cluster_analyses:
            badge = SEVERITY_BADGES.get(item.severity, item.severity)
            injection_tag = " · ⚠️ Injection Flagged" if item.is_prompt_injection_suspected else ""
            header = f"{badge} | {item.cluster_id} ({item.occurrence_count}x) — {item.plain_english_summary}{injection_tag}"
            with st.expander(header, expanded=(item.severity in {"CRITICAL", "HIGH"} or item.is_prompt_injection_suspected)):
                st.markdown(f"**Root Cause:** {item.root_cause}")
                st.markdown(f"**Recommended Fix:** {item.recommended_fix}")
                if item.citations:
                    citation_badges = " ".join(f"`[{c.runbook_id}] {c.section_title}`" for c in item.citations)
                    st.markdown(f"**Runbook Citations:** {citation_badges}")
                if item.is_prompt_injection_suspected:
                    st.warning(f"**Security Note:** {item.security_note}")
                source_cluster = cluster_lookup.get(item.cluster_id)
                if source_cluster:
                    st.code("\n".join(source_cluster.sample_lines), language="text")

    with tab_clusters:
        table_rows = [
            {
                "Cluster": c.cluster_id,
                "Severity": c.severity,
                "Service": c.service,
                "Count": c.count,
                "Template": c.template,
            }
            for c in summary.clusters
        ]
        st.dataframe(pd.DataFrame(table_rows), width="stretch", hide_index=True)

    with tab_export:
        json_payload = json.dumps(
            {
                "parse_summary": summary.model_dump(),
                "incident_report": report.model_dump(),
            },
            indent=2,
        )
        markdown_payload = format_markdown_report(summary, report)

        dl_col1, dl_col2 = st.columns(2)
        with dl_col1:
            st.download_button(
                "Download JSON",
                data=json_payload,
                file_name="incident_report.json",
                mime="application/json",
                width="stretch",
            )
        with dl_col2:
            st.download_button(
                "Download Markdown",
                data=markdown_payload,
                file_name="incident_report.md",
                mime="text/markdown",
                width="stretch",
            )


if __name__ == "__main__":
    main()
