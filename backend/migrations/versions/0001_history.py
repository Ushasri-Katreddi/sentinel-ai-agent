"""Create the isolated history table or adopt a known Sentinel layout."""
from alembic import op
import sqlalchemy as sa

revision = "0001_history"
down_revision = None
branch_labels = None
depends_on = None

TABLE = "threat_analyses"


def columns() -> list[sa.Column]:
    # Freeze the baseline here so later ORM edits cannot rewrite revision history.
    return [
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("timestamp", sa.DateTime, nullable=False),
        sa.Column("detected_at", sa.DateTime, nullable=False),
        sa.Column("source_ip", sa.String(45), nullable=False),
        sa.Column("destination_ip", sa.String(45)),
        sa.Column("username", sa.String(255)),
        sa.Column("event", sa.String(255)),
        sa.Column("failed_attempts", sa.Integer),
        sa.Column("country", sa.String(100)),
        sa.Column("device", sa.String(255)),
        sa.Column("score", sa.Integer, nullable=False),
        sa.Column("severity", sa.String(50), nullable=False),
        sa.Column("attack", sa.String(100), nullable=False),
        sa.Column("confidence", sa.Float, nullable=False),
        sa.Column("recommendation", sa.String(500), nullable=False),
        sa.Column("score_breakdown", sa.JSON),
        sa.Column("malicious_ip", sa.Boolean, nullable=False),
        sa.Column("abuse_score", sa.Integer),
        sa.Column("ioc_country", sa.String(100)),
        sa.Column("isp", sa.String(255)),
        sa.Column("intelligence_source", sa.String(100)),
        sa.Column("ml_prediction", sa.String(50)),
        sa.Column("ml_attack_probability", sa.Float),
        sa.Column("ml_confidence", sa.Float),
        sa.Column("ml_model_version", sa.String(50)),
        sa.Column("ml_result_source", sa.String(100)),
    ]


def adopt(inspector: sa.Inspector) -> None:
    dialect = op.get_bind().dialect
    existing = {c["name"]: c for c in inspector.get_columns(TABLE)}
    expected = {c.name: c for c in columns()}
    optional = {"detected_at", "device", "ioc_country",
                "ml_prediction", "ml_attack_probability", "ml_confidence",
                "ml_model_version", "ml_result_source"}
    if (existing.keys() - expected.keys() or expected.keys() - existing.keys() - optional
            or inspector.get_pk_constraint(TABLE)["constrained_columns"] != ["id"]
            or not (existing["id"]["default"] or existing["id"].get("identity"))):
        raise RuntimeError("Unknown history layout. Review a restored copy before migration.")

    for name, column in expected.items():
        if name not in existing:
            if name == "detected_at":
                # Preserve missing historical evidence while requiring future writes.
                op.add_column(TABLE, sa.Column(name, sa.DateTime))
                op.create_check_constraint("ck_threat_detection_present", TABLE,
                                           "detected_at IS NOT NULL", postgresql_not_valid=True)
            else:
                op.add_column(TABLE, column)
            continue
        old = existing[name]
        actual = old["type"]
        if name == "score_breakdown" and isinstance(actual, (sa.VARCHAR, sa.Text)):
            # Invalid JSON aborts the entire transaction. Never replace it with {}.
            op.alter_column(TABLE, name, type_=sa.JSON(), postgresql_using="score_breakdown::json")
        elif isinstance(column.type, sa.String) and isinstance(actual, sa.VARCHAR):
            if actual.length != column.type.length:
                # Refuse even trailing whitespace loss on a narrowing conversion.
                field = sa.column(name)
                source = sa.table(TABLE, field)
                too_long = sa.select(source.c[name]).where(
                    sa.func.length(field) > column.type.length
                ).exists()
                if op.get_bind().scalar(sa.select(too_long)):
                    raise RuntimeError(f"History exceeds the supported width for {name}")
                op.alter_column(TABLE, name, type_=column.type)
        elif actual.compile(dialect=dialect) != column.type.compile(dialect=dialect) and not (
            isinstance(column.type, sa.Float) and isinstance(actual, sa.DOUBLE_PRECISION)
        ):
            raise RuntimeError(f"Unsupported history type for {name}")
        if old["nullable"] != column.nullable:
            op.alter_column(TABLE, name, nullable=column.nullable)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    indexes = {}
    if inspector.has_table(TABLE):
        op.execute("LOCK TABLE threat_analyses IN ACCESS EXCLUSIVE MODE")
        adopt(inspector)
        indexes = {i["name"]: i for i in inspector.get_indexes(TABLE)}
    else:
        op.create_table(TABLE, *columns())

    op.create_check_constraint("ck_threat_score", TABLE, "score BETWEEN 0 AND 100")
    op.create_check_constraint("ck_threat_attempts", TABLE, "failed_attempts >= 0")
    for name, fields in (("ix_threat_analyses_source_ip", ["source_ip"]),
                         ("ix_threat_detected_id", ["detected_at", "id"])):
        if name not in indexes:
            op.create_index(name, TABLE, fields)
        elif indexes[name]["column_names"] != fields or indexes[name]["unique"]:
            raise RuntimeError(f"Incompatible existing index {name}")


def downgrade() -> None:
    raise RuntimeError("Restore the pre-migration backup into a separate database.")
