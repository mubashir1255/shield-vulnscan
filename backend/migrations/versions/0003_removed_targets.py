"""Remember which targets were removed from the dashboard."""
from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"


def upgrade():
    op.add_column("targets", sa.Column("removed_at", sa.DateTime(), nullable=True))


def downgrade():
    op.drop_column("targets", "removed_at")
