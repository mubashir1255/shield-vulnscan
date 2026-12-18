"""Record when a scan was requested and why it failed."""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"


def upgrade():
    op.add_column("scans", sa.Column("queued_at", sa.DateTime()))
    op.add_column("scans", sa.Column("error", sa.Text()))


def downgrade():
    op.drop_column("scans", "error")
    op.drop_column("scans", "queued_at")
