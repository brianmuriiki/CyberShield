"""real enforcement project setting

Revision ID: c7a4e2f19b30
Revises: 815d6e262e38
Create Date: 2026-12-24 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c7a4e2f19b30'
down_revision: Union[str, Sequence[str], None] = '815d6e262e38'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table('tenant_settings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('enforce_blocks', sa.Boolean(),
                                      server_default=sa.false(), nullable=False))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table('tenant_settings', schema=None) as batch_op:
        batch_op.drop_column('enforce_blocks')
