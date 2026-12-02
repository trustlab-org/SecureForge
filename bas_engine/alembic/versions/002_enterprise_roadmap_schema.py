"""Enterprise roadmap schema: schedules, scenarios, phishing, and api audit

Revision ID: a02_enterprise_schema
Revises: 94188141ef93
Create Date: 2026-10-27 22:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a02_enterprise_schema'
down_revision: Union[str, Sequence[str], None] = '94188141ef93'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Simulation Schedules
    op.create_table(
        'simulation_schedules',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('cron_expression', sa.String(), nullable=False),
        sa.Column('target', sa.String(), nullable=False),
        sa.Column('modules', sa.JSON(), nullable=True),
        sa.Column('options', sa.JSON(), nullable=True),
        sa.Column('scenario_id', sa.String(), nullable=True),
        sa.Column('status', sa.String(), nullable=False, server_default='ACTIVE'),
        sa.Column('last_run_at', sa.DateTime(), nullable=True),
        sa.Column('next_run_at', sa.DateTime(), nullable=True),
        sa.Column('last_status', sa.String(), nullable=True),
        sa.Column('last_simulation_id', sa.String(), nullable=True),
        sa.Column('created_by', sa.String(), nullable=False, server_default='Operator'),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_simulation_schedules_created_at'), 'simulation_schedules', ['created_at'], unique=False)
    op.create_index(op.f('ix_simulation_schedules_next_run_at'), 'simulation_schedules', ['next_run_at'], unique=False)
    op.create_index(op.f('ix_simulation_schedules_status'), 'simulation_schedules', ['status'], unique=False)

    # 2. Attack Scenarios (DAGs)
    op.create_table(
        'attack_scenarios',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('graph_data', sa.JSON(), nullable=True),
        sa.Column('target', sa.String(), nullable=True),
        sa.Column('status', sa.String(), nullable=False, server_default='DRAFT'),
        sa.Column('version', sa.String(), nullable=False, server_default='1.0.0'),
        sa.Column('created_by', sa.String(), nullable=False, server_default='Operator'),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_attack_scenarios_created_at'), 'attack_scenarios', ['created_at'], unique=False)

    # 3. Phishing Campaigns
    op.create_table(
        'phishing_campaigns',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('template_id', sa.String(), nullable=False, server_default='it_password_reset'),
        sa.Column('subject', sa.String(), nullable=False),
        sa.Column('sender_profile', sa.String(), nullable=True),
        sa.Column('status', sa.String(), nullable=False, server_default='DRAFT'),
        sa.Column('target_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('sent_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('opened_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('clicked_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('submitted_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('created_by', sa.String(), nullable=False, server_default='Operator'),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.Column('updated_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_phishing_campaigns_created_at'), 'phishing_campaigns', ['created_at'], unique=False)
    op.create_index(op.f('ix_phishing_campaigns_status'), 'phishing_campaigns', ['status'], unique=False)

    # 4. Phishing Targets
    op.create_table(
        'phishing_targets',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('campaign_id', sa.String(), nullable=False),
        sa.Column('email', sa.String(), nullable=False),
        sa.Column('first_name', sa.String(), nullable=True),
        sa.Column('last_name', sa.String(), nullable=True),
        sa.Column('department', sa.String(), nullable=True),
        sa.Column('tracking_token', sa.String(), nullable=False),
        sa.Column('status', sa.String(), nullable=False, server_default='PENDING'),
        sa.Column('sent_at', sa.DateTime(), nullable=True),
        sa.Column('opened_at', sa.DateTime(), nullable=True),
        sa.Column('clicked_at', sa.DateTime(), nullable=True),
        sa.Column('submitted_at', sa.DateTime(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['campaign_id'], ['phishing_campaigns.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('tracking_token')
    )
    op.create_index(op.f('ix_phishing_targets_campaign_id'), 'phishing_targets', ['campaign_id'], unique=False)
    op.create_index(op.f('ix_phishing_targets_status'), 'phishing_targets', ['status'], unique=False)
    op.create_index(op.f('ix_phishing_targets_tracking_token'), 'phishing_targets', ['tracking_token'], unique=True)

    # 5. API Audit Scans
    op.create_table(
        'api_audit_scans',
        sa.Column('id', sa.String(), nullable=False),
        sa.Column('name', sa.String(), nullable=False, server_default='API Security Audit'),
        sa.Column('target_url', sa.String(), nullable=False),
        sa.Column('spec_url', sa.String(), nullable=True),
        sa.Column('spec_format', sa.String(), nullable=True),
        sa.Column('status', sa.String(), nullable=False, server_default='QUEUED'),
        sa.Column('endpoints_scanned', sa.JSON(), nullable=True),
        sa.Column('vulnerabilities_found', sa.JSON(), nullable=True),
        sa.Column('stats', sa.JSON(), nullable=True),
        sa.Column('options', sa.JSON(), nullable=True),
        sa.Column('created_by', sa.String(), nullable=False, server_default='Operator'),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('finished_at', sa.DateTime(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_api_audit_scans_created_at'), 'api_audit_scans', ['created_at'], unique=False)
    op.create_index(op.f('ix_api_audit_scans_status'), 'api_audit_scans', ['status'], unique=False)


def downgrade() -> None:
    op.drop_table('api_audit_scans')
    op.drop_table('phishing_targets')
    op.drop_table('phishing_campaigns')
    op.drop_table('attack_scenarios')
    op.drop_table('simulation_schedules')
