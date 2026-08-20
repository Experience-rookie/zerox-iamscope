"""Domain models for ZeroX IAMScope findings and attack-path analysis."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class NodeType(StrEnum):
    PRINCIPAL = "principal"
    ROLE = "role"
    RESOURCE = "resource"
    EXTERNAL = "external"
    SERVICE = "service"


class Evidence(BaseModel):
    source: str
    statement: str
    data: dict[str, Any] = Field(default_factory=dict)
    redacted: bool = True


class GraphNode(BaseModel):
    id: str
    type: NodeType
    label: str
    account_id: str | None = None
    region: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str
    permission: str | None = None
    conditions: dict[str, Any] = Field(default_factory=dict)


class RemediationPlan(BaseModel):
    """Generated remediation guidance; commands are never executed by ZeroX."""

    aws_cli: list[str] = Field(default_factory=list)
    terraform: str | None = None
    prerequisites: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    category: str
    summary: str
    impact: str
    remediation: str
    remediation_plan: RemediationPlan | None = None
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    exposure: float = Field(default=0.5, ge=0.0, le=1.0)
    exploitability: float = Field(default=0.5, ge=0.0, le=1.0)
    blast_radius: float = Field(default=0.5, ge=0.0, le=1.0)
    resource: str
    evidence: list[Evidence] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    priority_score: float = Field(default=0.0, ge=0.0)

    def refresh_priority_score(self) -> None:
        severity_weight = {
            Severity.CRITICAL: 10.0,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.5,
            Severity.INFO: 0.5,
        }[self.severity]
        context = (self.confidence + self.exposure + self.exploitability + self.blast_radius) / 4
        self.priority_score = round(severity_weight * context, 2)

    def model_post_init(self, __context: Any, /) -> None:
        self.refresh_priority_score()


class AnalysisResult(BaseModel):
    tool: str = "ZeroX IAMScope"
    version: str = "3.0.0"
    profile: str | None = None
    account_id: str | None = None
    region: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def risk_score(self) -> float:
        return round(sum(item.priority_score for item in self.findings), 2)
