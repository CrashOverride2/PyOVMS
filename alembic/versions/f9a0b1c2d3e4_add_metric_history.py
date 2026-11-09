"""Add metric_samples and metric_daily

Revision ID: f9a0b1c2d3e4
Revises: e8f9a0b1c2d3
Create Date: 2026-11-04 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'f9a0b1c2d3e4'
down_revision: Union[str, None] = 'e8f9a0b1c2d3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('metric_samples',
        sa.Column('id', sa.BigInteger().with_variant(sa.Integer(), 'sqlite'), autoincrement=True, nullable=False),
        sa.Column('vehicle_id_fk', sa.Integer(), nullable=False),
        sa.Column('metric', sa.String(length=32), nullable=False),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False),
        sa.Column('value', sa.Float(), nullable=False),
        sa.ForeignKeyConstraint(['vehicle_id_fk'], ['vehicles.id'],
                                name='fk_metric_samples_vehicle_id_fk_vehicles', ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_metric_samples_vehicle_metric_ts', 'metric_samples',
                    ['vehicle_id_fk', 'metric', 'timestamp'], unique=False)
    op.create_index('ix_metric_samples_timestamp', 'metric_samples', ['timestamp'], unique=False)

    op.create_table('metric_daily',
        sa.Column('vehicle_id_fk', sa.Integer(), nullable=False),
        sa.Column('metric', sa.String(length=32), nullable=False),
        sa.Column('day', sa.Date(), nullable=False),
        sa.Column('min_value', sa.Float(), nullable=False),
        sa.Column('max_value', sa.Float(), nullable=False),
        sa.Column('sum_value', sa.Float(), nullable=False),
        sa.Column('sample_count', sa.Integer(), nullable=False),
        sa.Column('last_value', sa.Float(), nullable=False),
        sa.Column('last_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['vehicle_id_fk'], ['vehicles.id'],
                                name='fk_metric_daily_vehicle_id_fk_vehicles', ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('vehicle_id_fk', 'metric', 'day'),
    )
    op.create_index('ix_metric_daily_day', 'metric_daily', ['day'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_metric_daily_day', table_name='metric_daily')
    op.drop_table('metric_daily')
    op.drop_index('ix_metric_samples_timestamp', table_name='metric_samples')
    op.drop_index('ix_metric_samples_vehicle_metric_ts', table_name='metric_samples')
    op.drop_table('metric_samples')
