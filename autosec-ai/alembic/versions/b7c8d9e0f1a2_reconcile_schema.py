"""reconcile_schema

Additive reconciliation of the Alembic-managed schema with the current ORM
models. Safe for a fresh database and intentionally non-destructive: it only
widens ID columns, adds missing columns, and creates the vault table.

Revision ID: b7c8d9e0f1a2
Revises: ef1cbde44d0a
Create Date: 2026-12-03 18:30:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "b7c8d9e0f1a2"
down_revision: Union[str, None] = "ef1cbde44d0a"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Widen IDs to match the ORM (Firebase UIDs / external providers).
    op.alter_column(
        "users", "id", existing_type=sa.String(length=16), type_=sa.String(length=255)
    )
    op.alter_column(
        "scans", "id", existing_type=sa.String(length=16), type_=sa.String(length=255)
    )
    op.alter_column(
        "scans",
        "user_id",
        existing_type=sa.String(length=16),
        type_=sa.String(length=255),
    )
    op.alter_column(
        "scan_results",
        "id",
        existing_type=sa.String(length=16),
        type_=sa.String(length=255),
    )
    op.alter_column(
        "scan_results",
        "scan_id",
        existing_type=sa.String(length=16),
        type_=sa.String(length=255),
    )
    op.alter_column(
        "audit_log",
        "id",
        existing_type=sa.String(length=16),
        type_=sa.String(length=255),
    )
    op.alter_column(
        "audit_log",
        "user_id",
        existing_type=sa.String(length=16),
        type_=sa.String(length=255),
    )

    # Persisted password-reset tokens (survive restarts).
    op.add_column("users", sa.Column("reset_token_hash", sa.String(length=64)))
    op.add_column("users", sa.Column("reset_token_expires", sa.DateTime(timezone=True)))
    op.create_index(
        op.f("ix_users_reset_token_hash"),
        "users",
        ["reset_token_hash"],
        unique=False,
    )

    # Scan result enrichment columns present in the ORM.
    op.add_column("scan_results", sa.Column("vuln_id", sa.String(length=255)))
    op.add_column("scan_results", sa.Column("raw_response_snippet", sa.Text()))
    op.add_column("scan_results", sa.Column("validation_status", sa.String(length=40)))
    op.add_column("scan_results", sa.Column("first_detected", sa.String(length=40)))
    op.add_column("scan_results", sa.Column("remediation_status", sa.String(length=40)))
    op.add_column("scan_results", sa.Column("assigned_owner", sa.String(length=255)))
    op.add_column("scan_results", sa.Column("target_date", sa.String(length=40)))
    op.add_column("scan_results", sa.Column("ticket_reference", sa.String(length=255)))
    op.add_column("scan_results", sa.Column("evidence_refs", sa.Text()))
    op.add_column("scan_results", sa.Column("evidence_hashes", sa.Text()))
    op.create_index(
        op.f("ix_scan_results_vuln_id"),
        "scan_results",
        ["vuln_id"],
        unique=False,
    )

    # Envelope-encrypted vault credentials.
    op.create_table(
        "vault_credentials",
        sa.Column("id", sa.String(length=255), nullable=False),
        sa.Column("user_id", sa.String(length=255), nullable=False),
        sa.Column("label", sa.String(length=120), nullable=True),
        sa.Column("credential_type", sa.String(length=20), nullable=False),
        sa.Column("header_name", sa.String(length=120), nullable=True),
        sa.Column("target_host", sa.String(length=255), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("wrapped_dek", sa.LargeBinary(), nullable=False),
        sa.Column("kek_id", sa.String(length=255), nullable=False),
        sa.Column("algo", sa.String(length=40), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("use_count", sa.Integer(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_vault_credentials_user_id"),
        "vault_credentials",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_vault_credentials_target_host"),
        "vault_credentials",
        ["target_host"],
        unique=False,
    )
    op.create_index(
        "idx_vault_user_host",
        "vault_credentials",
        ["user_id", "target_host"],
        unique=False,
    )
    op.create_index(
        "idx_vault_expires",
        "vault_credentials",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("idx_vault_expires", table_name="vault_credentials")
    op.drop_index("idx_vault_user_host", table_name="vault_credentials")
    op.drop_index(
        op.f("ix_vault_credentials_target_host"), table_name="vault_credentials"
    )
    op.drop_index(op.f("ix_vault_credentials_user_id"), table_name="vault_credentials")
    op.drop_table("vault_credentials")

    op.drop_index(op.f("ix_scan_results_vuln_id"), table_name="scan_results")
    op.drop_column("scan_results", "evidence_hashes")
    op.drop_column("scan_results", "evidence_refs")
    op.drop_column("scan_results", "ticket_reference")
    op.drop_column("scan_results", "target_date")
    op.drop_column("scan_results", "assigned_owner")
    op.drop_column("scan_results", "remediation_status")
    op.drop_column("scan_results", "first_detected")
    op.drop_column("scan_results", "validation_status")
    op.drop_column("scan_results", "raw_response_snippet")
    op.drop_column("scan_results", "vuln_id")

    op.drop_index(op.f("ix_users_reset_token_hash"), table_name="users")
    op.drop_column("users", "reset_token_expires")
    op.drop_column("users", "reset_token_hash")

    op.alter_column(
        "audit_log",
        "user_id",
        existing_type=sa.String(length=255),
        type_=sa.String(length=16),
    )
    op.alter_column(
        "audit_log",
        "id",
        existing_type=sa.String(length=255),
        type_=sa.String(length=16),
    )
    op.alter_column(
        "scan_results",
        "scan_id",
        existing_type=sa.String(length=255),
        type_=sa.String(length=16),
    )
    op.alter_column(
        "scan_results",
        "id",
        existing_type=sa.String(length=255),
        type_=sa.String(length=16),
    )
    op.alter_column(
        "scans",
        "user_id",
        existing_type=sa.String(length=255),
        type_=sa.String(length=16),
    )
    op.alter_column(
        "scans",
        "id",
        existing_type=sa.String(length=255),
        type_=sa.String(length=16),
    )
    op.alter_column(
        "users", "id", existing_type=sa.String(length=255), type_=sa.String(length=16)
    )
