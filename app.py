import json
from pathlib import Path
import pandas as pd
import streamlit as st
from agent import (
    analyze_logs,
    build_offline_baseline_report,
    get_active_provider,
    is_provider_configured,
)
from models import IncidentReport, ParseSummary, RunbookSection
from parser import parse_and_cluster_logs

DATA_DIR = Path(__file__).resolve().parent / "data"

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


def render_redaction_breakdown(summary: ParseSummary) -> str:
    counts = summary.redaction_counts
    return (
        f"IPv4: {counts.ipv4_count} | "
        f"Hosts: {counts.hostname_count} | "
        f"Users: {counts.user_count} | "
        f"Emails: {counts.email_count} | "
        f"Secrets: {counts.secret_count}"
    )


def main() -> None:
    st.title("🛡️ Server Log Error Explainer & Alert Summarizer")
    st.caption("Applied AI Engineering Capstone • Group 2 (Survey Corps) • PII Redaction + Deduplication + Tool-Calling RAG Agent")

    sample_files = list_sample_files()
    default_provider = get_active_provider()
    provider_options = ["gemini", "azure"]
    default_idx = provider_options.index(default_provider) if default_provider in provider_options else 0

    with st.sidebar:
        st.header("Log Input")
        input_mode = st.radio(
            "Source",
            ["Sample Loghub File", "Upload Log File", "Paste Raw Logs"],
        )

        raw_logs = ""
        source_label = ""
        if input_mode == "Sample Loghub File":
            if sample_files:
                selected_sample = st.selectbox(
                    "Select sample file",
                    sample_files,
                    format_func=lambda p: p.name,
                )
                raw_logs = selected_sample.read_text(encoding="utf-8", errors="replace")
                source_label = selected_sample.name
            else:
                st.warning("No .log files found in data/.")
        elif input_mode == "Upload Log File":
            uploaded = st.file_uploader("Upload .log or .txt file", type=["log", "txt"])
            if uploaded is not None:
                raw_logs = uploaded.getvalue().decode("utf-8", errors="replace")
                source_label = uploaded.name
        else:
            raw_logs = st.text_area(
                "Paste server logs",
                height=220,
                placeholder="[Sun Dec 04 04:51:18 2005] [error] mod_jk child workerEnv in error state 6",
            )
            source_label = "Pasted Logs"

        st.divider()
        st.header("Agent & Provider Settings")
        selected_provider = st.selectbox("LLM Provider (.env toggle)", provider_options, index=default_idx)
        provider_ready, provider_status = is_provider_configured(selected_provider)

        analysis_mode = st.radio(
            "Analysis Mode",
            [
                "AI Agent (LLM + Tools + RAG)",
                "Deterministic Baseline + Local Runbooks",
            ],
            index=0 if provider_ready else 1,
        )
        max_clusters = st.slider("Max prioritized clusters to explain", min_value=5, max_value=40, value=15, step=5)
        severity_filter = st.multiselect(
            "Filter severities",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        )

        if provider_ready:
            st.success(provider_status)
        else:
            st.info(provider_status)

        run_clicked = st.button("Analyze Logs", type="primary", width="stretch")

    if not raw_logs.strip():
        st.info("Select a sample Loghub file, upload a `.log` file, or paste log lines in the sidebar to begin.")
        return

    if run_clicked or "analysis_result" not in st.session_state or st.session_state.get("last_source") != source_label:
        with st.spinner("Redacting PII, clustering logs, and grounding against troubleshooting runbooks..."):
            if analysis_mode == "AI Agent (LLM + Tools + RAG)":
                if not provider_ready:
                    st.warning(f"{provider_status} Falling back to Deterministic Baseline + Local Runbooks.")
                    summary = parse_and_cluster_logs(raw_logs)
                    report, runbooks = build_offline_baseline_report(summary, max_clusters=max_clusters)
                    used_mode = "Deterministic Baseline + Local Runbooks"
                else:
                    try:
                        summary, report, runbooks = analyze_logs(
                            raw_logs,
                            provider_override=selected_provider,
                            max_clusters_for_llm=max_clusters,
                        )
                        used_mode = f"AI Agent ({selected_provider})"
                    except Exception as exc:
                        st.error(f"Live LLM call failed ({exc}). Falling back to Deterministic Baseline.")
                        summary = parse_and_cluster_logs(raw_logs)
                        report, runbooks = build_offline_baseline_report(summary, max_clusters=max_clusters)
                        used_mode = "Deterministic Baseline + Local Runbooks"
            else:
                summary = parse_and_cluster_logs(raw_logs)
                report, runbooks = build_offline_baseline_report(summary, max_clusters=max_clusters)
                used_mode = "Deterministic Baseline + Local Runbooks"

            st.session_state["analysis_result"] = (summary, report, runbooks, used_mode)
            st.session_state["last_source"] = source_label

    summary, report, runbooks, used_mode = st.session_state["analysis_result"]

    if report.prompt_injection_detected or summary.suspicious_cluster_count > 0:
        st.error(
            f"Security Warning: Detected {summary.suspicious_cluster_count} suspicious log cluster(s) containing "
            "prompt-injection patterns. Embedded log instructions were treated strictly as untrusted data and ignored."
        )

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Raw Log Lines", f"{summary.non_empty_lines:,}")
    col2.metric("Unique Clusters", f"{summary.unique_clusters:,}")
    col3.metric("Compression Ratio", f"{summary.compression_ratio}x")
    col4.metric("PII / Secrets Redacted", f"{summary.redaction_counts.total_redactions:,}")

    st.caption(f"Source: `{source_label}` • Mode: `{used_mode}` • Redactions — {render_redaction_breakdown(summary)}")

    st.subheader(f"Executive Summary — Risk: {report.overall_risk_level}")
    st.write(report.executive_summary)

    tab_explained, tab_clusters, tab_runbooks, tab_export = st.tabs([
        "Explained Error Clusters",
        "All Deduplicated Clusters",
        "Cited Runbooks (RAG)",
        "Export Report",
    ])

    cluster_lookup = {c.cluster_id: c for c in summary.clusters}

    with tab_explained:
        filtered_analyses = [a for a in report.cluster_analyses if a.severity in severity_filter]
        if not filtered_analyses:
            st.info("No explained clusters match the selected severity filters.")
        for item in filtered_analyses:
            badge = SEVERITY_BADGES.get(item.severity, item.severity)
            injection_tag = " • ⚠️ PROMPT INJECTION FLAGGED" if item.is_prompt_injection_suspected else ""
            header = f"{badge} | {item.cluster_id} ({item.occurrence_count}x) — {item.plain_english_summary}{injection_tag}"
            with st.expander(header, expanded=(item.severity in {"CRITICAL", "HIGH"} or item.is_prompt_injection_suspected)):
                st.markdown(f"**Root Cause:** {item.root_cause}")
                st.markdown(f"**Recommended Fix:** {item.recommended_fix}")
                if item.citations:
                    citation_badges = " ".join(f"`[{c.runbook_id}] {c.section_title}`" for c in item.citations)
                    st.markdown(f"**Runbook Citations:** {citation_badges}")
                else:
                    st.markdown("**Runbook Citations:** None matched")

                if item.is_prompt_injection_suspected:
                    st.warning(f"**Security Note:** {item.security_note}")
                else:
                    st.caption(f"Security Note: {item.security_note}")

                source_cluster = cluster_lookup.get(item.cluster_id)
                if source_cluster:
                    st.markdown("**Sanitized Sample Lines:**")
                    st.code("\n".join(source_cluster.sample_lines), language="text")

    with tab_clusters:
        filtered_clusters = [c for c in summary.clusters if c.severity in severity_filter]
        table_rows = [
            {
                "Cluster ID": c.cluster_id,
                "Severity": c.severity,
                "Service": c.service,
                "Count": c.count,
                "Suspicious": c.suspicious_injection,
                "Template": c.template,
                "First Seen": c.first_seen or "",
                "Last Seen": c.last_seen or "",
            }
            for c in filtered_clusters
        ]
        st.dataframe(pd.DataFrame(table_rows), width="stretch", hide_index=True)

    with tab_runbooks:
        if not runbooks:
            st.info("No runbook sections retrieved.")
        for section in runbooks:
            assert isinstance(section, RunbookSection)
            with st.expander(f"[{section.runbook_id}] {section.section_title} ({section.source_file})"):
                st.markdown(section.content)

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
                "Download JSON Report",
                data=json_payload,
                file_name="incident_report.json",
                mime="application/json",
                width="stretch",
            )
        with dl_col2:
            st.download_button(
                "Download Markdown Report",
                data=markdown_payload,
                file_name="incident_report.md",
                mime="text/markdown",
                width="stretch",
            )
        st.markdown("### Markdown Preview")
        st.markdown(markdown_payload)


if __name__ == "__main__":
    main()
