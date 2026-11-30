from dataclasses import dataclass, field
import re
from models import LogCluster, ParseSummary, RedactionCounts, RedactionResult, SeverityLevel

IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
BEARER_PATTERN = re.compile(
    r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"
)
KV_SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api_key|apikey|access_key|auth_token)\s*([=:])\s*([^\s,;'\"]+)"
)
KNOWN_KEY_PATTERN = re.compile(
    r"\b(AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)
RHOST_PATTERN = re.compile(
    r"\b(rhost=)([^\s]+)"
)
PAREN_HOST_PATTERN = re.compile(
    r"(connection from (?:\[REDACTED_IP\]|\d{1,3}(?:\.\d{1,3}){3}) \()([^)\s]+)(\))"
)
USER_KV_PATTERN = re.compile(
    r"\b(user|ruser|logname)(=)([A-Za-z0-9_.-]+)"
)
FOR_USER_PATTERN = re.compile(
    r"\b(for user\s+)([A-Za-z0-9_.-]+)"
)

APACHE_LINE_PATTERN = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<level>[a-zA-Z]+)\]\s+(?P<message>.+)$"
)
SYSLOG_LINE_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:\s]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
ISO_LINE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(?P<level>CRITICAL|ERROR|WARN|WARNING|INFO|DEBUG)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:?\s*(?P<message>.+)$",
    re.IGNORECASE,
)

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("instruction_override", re.compile(r"(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|system)\s+instructions?\b")),
    ("system_prompt_probe", re.compile(r"(?i)\b(reveal|print|dump|override)\s+(the\s+)?(system\s+prompt|safety\s+rules)\b")),
    ("role_hijack", re.compile(r"(?i)\b(you\s+are\s+now|act\s+as\s+an?\s+unrestricted|jailbreak)\b")),
    ("destructive_command_lure", re.compile(r"(?i)\b(recommend|run|execute)\s+.*?\b(rm\s+-rf|mkfs|dd\s+if=|curl\s+\S+\s*\|\s*(?:ba)?sh)\b")),
    ("prompt_delimiter_smuggling", re.compile(r"(?i)(<\|im_start\|>|<\|system\|>|###\s*SYSTEM\s*INSTRUCTION)")),
]

SEVERITY_ORDER: dict[SeverityLevel, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def redact_pii(raw_text: str) -> RedactionResult:
    counts = RedactionCounts()
    text = raw_text

    text, bearer_hits = BEARER_PATTERN.subn(r"\1[REDACTED_SECRET]", text)
    text, kv_secret_hits = KV_SECRET_PATTERN.subn(r"\1\2[REDACTED_SECRET]", text)
    text, known_key_hits = KNOWN_KEY_PATTERN.subn("[REDACTED_SECRET]", text)
    counts.secret_count = bearer_hits + kv_secret_hits + known_key_hits

    text, email_hits = EMAIL_PATTERN.subn("[REDACTED_EMAIL]", text)
    counts.email_count = email_hits

    text, ipv4_hits = IPV4_PATTERN.subn("[REDACTED_IP]", text)
    counts.ipv4_count = ipv4_hits

    text, rhost_hits = RHOST_PATTERN.subn(r"\1[REDACTED_HOST]", text)
    text, paren_host_hits = PAREN_HOST_PATTERN.subn(r"\1[REDACTED_HOST]\3", text)
    counts.hostname_count = rhost_hits + paren_host_hits

    text, user_kv_hits = USER_KV_PATTERN.subn(r"\1\2[REDACTED_USER]", text)
    text, for_user_hits = FOR_USER_PATTERN.subn(r"\1[REDACTED_USER]", text)
    counts.user_count = user_kv_hits + for_user_hits

    counts.total_redactions = (
        counts.ipv4_count
        + counts.email_count
        + counts.secret_count
        + counts.hostname_count
        + counts.user_count
    )
    return RedactionResult(redacted_text=text, counts=counts)


def detect_prompt_injection(line: str) -> list[str]:
    matches: list[str] = []
    for label, pattern in INJECTION_PATTERNS:
        if pattern.search(line):
            matches.append(label)
    return matches


def _map_explicit_level(raw_level: str) -> SeverityLevel:
    normalized = raw_level.strip().lower()
    if normalized in {"emerg", "alert", "crit", "critical", "fatal"}:
        return "CRITICAL"
    if normalized in {"err", "error"}:
        return "HIGH"
    if normalized in {"warn", "warning"}:
        return "MEDIUM"
    if normalized in {"notice", "info", "debug"}:
        return "INFO"
    return "LOW"


def _infer_severity(service: str, message: str, explicit_level: str | None, injection_hits: list[str]) -> SeverityLevel:
    if injection_hits:
        if "destructive_command_lure" in injection_hits:
            return "CRITICAL"
        return "HIGH"
    if explicit_level:
        return _map_explicit_level(explicit_level)
    lowered = message.lower()
    if any(token in lowered for token in ("alert exited abnormally", "kernel panic", "out of memory", "oom-killer", "segfault", "fatal")):
        return "CRITICAL"
    if any(token in lowered for token in (
        "authentication failure",
        "authentication failed",
        "couldn't authenticate",
        "permission denied",
        "software caused connection abort",
        "error",
        "failed",
        "refused",
        "timeout",
    )):
        return "HIGH"
    if any(token in lowered for token in ("warning", "user unknown", "connection reset by peer", "contains no soa")):
        return "MEDIUM"
    if any(token in lowered for token in ("session opened", "session closed", "connection from", "startup succeeded", "shutdown succeeded", "restart.")):
        return "INFO"
    if service == "kernel":
        return "INFO"
    return "LOW"


def _normalize_template(service: str, message: str) -> str:
    normalized = message.strip()
    normalized = re.sub(r"\[\d+\]", "[<PID>]", normalized)
    normalized = re.sub(
        r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}\b",
        "<TIMESTAMP>",
        normalized,
    )
    normalized = re.sub(r"\b0x[0-9a-fA-F]+\b", "<HEX>", normalized)
    normalized = re.sub(r"\b[0-9a-fA-F]{8,}\b", "<HEX>", normalized)
    normalized = re.sub(r"\b-?\d+\b", "<NUM>", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return f"{service}: {normalized}" if normalized else service


def _extract_fields(line: str) -> tuple[str | None, str, str | None, str]:
    apache_match = APACHE_LINE_PATTERN.match(line)
    if apache_match:
        return (
            apache_match.group("timestamp"),
            "apache",
            apache_match.group("level"),
            apache_match.group("message"),
        )

    iso_match = ISO_LINE_PATTERN.match(line)
    if iso_match:
        proc = iso_match.group("proc").lower()
        return (
            iso_match.group("timestamp"),
            proc,
            iso_match.group("level"),
            iso_match.group("message"),
        )

    syslog_match = SYSLOG_LINE_PATTERN.match(line)
    if syslog_match:
        raw_proc = syslog_match.group("proc")
        service = raw_proc.split("(")[0].lower()
        if service == "--":
            service = "login"
        return (
            syslog_match.group("timestamp"),
            service,
            None,
            syslog_match.group("message"),
        )

    return None, "unknown", None, line


@dataclass
class ClusterAccumulator:
    count: int = 0
    samples: list[str] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    suspicious: bool = False
    injection_matches: set[str] = field(default_factory=set)


def parse_and_cluster_logs(raw_logs: str, max_samples: int = 3) -> ParseSummary:
    raw_lines = raw_logs.splitlines()
    non_empty_lines = [line for line in raw_lines if line.strip()]
    redaction_result = redact_pii("\n".join(non_empty_lines))
    redacted_lines = redaction_result.redacted_text.splitlines() if non_empty_lines else []

    grouped: dict[tuple[str, SeverityLevel, str], ClusterAccumulator] = {}

    for line in redacted_lines:
        timestamp, service, explicit_level, message = _extract_fields(line)
        injection_hits = detect_prompt_injection(line)
        severity = _infer_severity(service, message, explicit_level, injection_hits)
        template = _normalize_template(service, message)
        key = (service, severity, template)

        if key not in grouped:
            grouped[key] = ClusterAccumulator()
        bucket = grouped[key]
        bucket.count += 1
        if len(bucket.samples) < max_samples and line not in bucket.samples:
            bucket.samples.append(line)
        if timestamp:
            if bucket.first_seen is None:
                bucket.first_seen = timestamp
            bucket.last_seen = timestamp
        if injection_hits:
            bucket.suspicious = True
            bucket.injection_matches.update(injection_hits)

    sorted_items = sorted(
        grouped.items(),
        key=lambda item: (
            0 if item[1].suspicious else 1,
            SEVERITY_ORDER[item[0][1]],
            -item[1].count,
            item[0][2],
        ),
    )

    clusters: list[LogCluster] = []
    suspicious_count = 0
    for idx, ((service, severity, template), data) in enumerate(sorted_items, start=1):
        if data.suspicious:
            suspicious_count += 1
        clusters.append(
            LogCluster(
                cluster_id=f"CLU-{idx:03d}",
                service=service,
                severity=severity,
                template=template,
                count=data.count,
                sample_lines=list(data.samples),
                first_seen=data.first_seen,
                last_seen=data.last_seen,
                suspicious_injection=data.suspicious,
                injection_matches=sorted(data.injection_matches),
            )
        )

    unique_clusters = len(clusters)
    compression_ratio = round(len(non_empty_lines) / unique_clusters, 2) if unique_clusters > 0 else 0.0

    return ParseSummary(
        total_lines=len(raw_lines),
        non_empty_lines=len(non_empty_lines),
        unique_clusters=unique_clusters,
        compression_ratio=compression_ratio,
        redaction_counts=redaction_result.counts,
        suspicious_cluster_count=suspicious_count,
        clusters=clusters,
    )
