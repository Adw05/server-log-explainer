from typing import Literal
from pydantic import BaseModel, Field

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
RiskLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


class RedactionCounts(BaseModel):
    ipv4_count: int = 0
    email_count: int = 0
    secret_count: int = 0
    hostname_count: int = 0
    user_count: int = 0
    total_redactions: int = 0


class RedactionResult(BaseModel):
    redacted_text: str
    counts: RedactionCounts


class LogCluster(BaseModel):
    cluster_id: str
    service: str
    severity: SeverityLevel
    template: str
    count: int
    sample_lines: list[str]
    first_seen: str | None = None
    last_seen: str | None = None
    suspicious_injection: bool = False
    injection_matches: list[str] = Field(default_factory=list)


class ParseSummary(BaseModel):
    total_lines: int
    non_empty_lines: int
    unique_clusters: int
    compression_ratio: float
    redaction_counts: RedactionCounts
    suspicious_cluster_count: int
    clusters: list[LogCluster]


class RunbookSection(BaseModel):
    runbook_id: str
    source_file: str
    section_title: str
    content: str


class RunbookCitation(BaseModel):
    runbook_id: str
    source_file: str
    section_title: str


class ClusterExplanation(BaseModel):
    cluster_id: str
    severity: SeverityLevel
    occurrence_count: int
    plain_english_summary: str
    root_cause: str
    recommended_fix: str
    citations: list[RunbookCitation]
    is_prompt_injection_suspected: bool
    security_note: str


class IncidentReport(BaseModel):
    executive_summary: str
    overall_risk_level: RiskLevel
    total_lines_analyzed: int
    unique_cluster_count: int
    prompt_injection_detected: bool
    cluster_analyses: list[ClusterExplanation]
