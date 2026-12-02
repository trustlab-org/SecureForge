from sqlalchemy import (
    Column,
    String,
    Text,
    DateTime,
    ForeignKey,
    JSON,
    Float,
    Boolean,
    Integer
)

from sqlalchemy.orm import relationship

from bas_engine.database.connection import Base

from datetime import datetime, timezone
import uuid


def _utcnow():
    """Timezone-naive UTC datetime (to match naive DateTime columns)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class SimulationDB(Base):

    __tablename__ = "simulations"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )

    name = Column(String)

    target = Column(String)

    status = Column(String, index=True)

    created_by = Column(String)

    metadata_json = Column(JSON)
    
    modules = Column(JSON)
    
    detection_summary = Column(JSON)

    soc_score = Column(Float)

    coverage_data = Column(JSON)

    blindspot_data = Column(JSON)

    sigma_rules = Column(JSON)

    created_at = Column(
        DateTime,
        default=_utcnow,
        index=True
    )

    updated_at = Column(
        DateTime,
        default=_utcnow,
        onupdate=_utcnow
    )

    started_at = Column(DateTime)

    finished_at = Column(DateTime)
    

    module_results = relationship(
        "ModuleResultDB",
        back_populates="simulation",
        cascade="all, delete-orphan"
    )


class ModuleResultDB(Base):

    __tablename__ = "module_results"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )

    simulation_id = Column(
        String,
        ForeignKey("simulations.id")
    )

    module = Column(String)

    status = Column(String)

    error = Column(Text)

    stats = Column(JSON)

    started_at = Column(DateTime)

    finished_at = Column(DateTime)

    duration_s = Column(Float)

    simulation = relationship(
        "SimulationDB",
        back_populates="module_results"
    )

    findings = relationship(
        "FindingDB",
        back_populates="module_result",
        cascade="all, delete-orphan"
    )


class FindingDB(Base):

    __tablename__ = "findings"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())  # L1 fix: always generate a UUID if caller omits it
    )

    module_result_id = Column(
        String,
        ForeignKey("module_results.id")
    )

    title = Column(String)

    description = Column(Text)

    severity = Column(String)

    mitre_id = Column(String)

    evidence = Column(Text)

    remediation = Column(Text)

    raw_data = Column(JSON)

    timestamp = Column(DateTime)

    module_result = relationship(
        "ModuleResultDB",
        back_populates="findings"
    )


class EventDB(Base):

    __tablename__ = "events"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )

    event_type = Column(String)

    payload = Column(JSON)

    timestamp = Column(DateTime)

class IntegrationDB(Base):

    __tablename__ = "integrations"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )

    name = Column(String)

    type = Column(String)

    target = Column(String)

    status = Column(
        String,
        default="Active"
    )

    created_at = Column(
        DateTime,
        default=_utcnow
    )


class SimulationScheduleDB(Base):
    __tablename__ = "simulation_schedules"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    cron_expression = Column(String, nullable=False)
    target = Column(String, nullable=False)
    modules = Column(JSON, default=list)
    options = Column(JSON, default=dict)
    scenario_id = Column(String, nullable=True)
    status = Column(String, default="ACTIVE", index=True)  # ACTIVE, PAUSED, DISABLED
    last_run_at = Column(DateTime, nullable=True)
    next_run_at = Column(DateTime, nullable=True, index=True)
    last_status = Column(String, nullable=True)
    last_simulation_id = Column(String, nullable=True)
    created_by = Column(String, default="Operator")
    created_at = Column(DateTime, default=_utcnow, index=True)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class AttackScenarioDB(Base):
    __tablename__ = "attack_scenarios"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    graph_data = Column(JSON, default=dict)  # nodes, edges, viewport
    target = Column(String, nullable=True)
    status = Column(String, default="DRAFT")  # DRAFT, PUBLISHED, ARCHIVED
    version = Column(String, default="1.0.0")
    created_by = Column(String, default="Operator")
    created_at = Column(DateTime, default=_utcnow, index=True)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class PhishingCampaignDB(Base):
    __tablename__ = "phishing_campaigns"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )
    name = Column(String, nullable=False)
    template_id = Column(String, default="it_password_reset")
    subject = Column(String, nullable=False)
    sender_profile = Column(String, default="Security Awareness <security@company.local>")
    status = Column(String, default="DRAFT", index=True)  # DRAFT, ACTIVE, COMPLETED, ARCHIVED
    target_count = Column(Integer, default=0)
    sent_count = Column(Integer, default=0)
    opened_count = Column(Integer, default=0)
    clicked_count = Column(Integer, default=0)
    submitted_count = Column(Integer, default=0)
    created_by = Column(String, default="Operator")
    created_at = Column(DateTime, default=_utcnow, index=True)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)

    targets = relationship(
        "PhishingTargetDB",
        back_populates="campaign",
        cascade="all, delete-orphan"
    )


class PhishingTargetDB(Base):
    __tablename__ = "phishing_targets"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )
    campaign_id = Column(
        String,
        ForeignKey("phishing_campaigns.id", ondelete="CASCADE"),
        index=True
    )
    email = Column(String, nullable=False)
    first_name = Column(String, nullable=True)
    last_name = Column(String, nullable=True)
    department = Column(String, nullable=True)
    tracking_token = Column(String, unique=True, index=True, nullable=False)
    status = Column(String, default="PENDING", index=True)  # PENDING, SENT, OPENED, CLICKED, SUBMITTED
    sent_at = Column(DateTime, nullable=True)
    opened_at = Column(DateTime, nullable=True)
    clicked_at = Column(DateTime, nullable=True)
    submitted_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow)

    campaign = relationship(
        "PhishingCampaignDB",
        back_populates="targets"
    )


class ApiAuditScanDB(Base):
    __tablename__ = "api_audit_scans"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid.uuid4())
    )
    name = Column(String, nullable=False, default="API Security Audit")
    target_url = Column(String, nullable=False)
    spec_url = Column(String, nullable=True)
    spec_format = Column(String, nullable=True)  # openapi_v3, swagger_v2, raw_endpoints
    status = Column(String, default="QUEUED", index=True)  # QUEUED, RUNNING, COMPLETED, FAILED
    endpoints_scanned = Column(JSON, default=list)
    vulnerabilities_found = Column(JSON, default=list)
    stats = Column(JSON, default=dict)
    options = Column(JSON, default=dict)
    created_by = Column(String, default="Operator")
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)