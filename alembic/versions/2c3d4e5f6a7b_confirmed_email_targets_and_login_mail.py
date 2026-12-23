"""Add push_subscriptions.confirmed and vehicles.login_rejected_mail_at

Revision ID: 2c3d4e5f6a7b
Revises: 1b2c3d4e5f6a
Create Date: 2026-12-22 14:00:00.000000

Existing rows count as confirmed.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '2c3d4e5f6a7b'
down_revision: Union[str, None] = '1b2c3d4e5f6a'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('push_subscriptions', schema=None) as batch_op:
        batch_op.add_column(sa.Column('confirmed', sa.Boolean(), server_default=sa.true(), nullable=False))
    with op.batch_alter_table('vehicles', schema=None) as batch_op:
        batch_op.add_column(sa.Column('login_rejected_mail_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    # An address nobody agreed to must not start receiving mail with the older code.
    targets = sa.table('push_subscriptions', sa.column('confirmed', sa.Boolean()))
    op.execute(targets.delete().where(targets.c.confirmed == sa.false()))
    with op.batch_alter_table('vehicles', schema=None) as batch_op:
        batch_op.drop_column('login_rejected_mail_at')
    with op.batch_alter_table('push_subscriptions', schema=None) as batch_op:
        batch_op.drop_column('confirmed')
