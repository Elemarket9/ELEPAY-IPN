"""Refuse to run services under a database role that could bypass the ledger's protections
(Security v2.1 §7 layer 4: no runtime superuser).

A superuser, a BYPASSRLS role, or the owner of any IPN table can switch off the append-only
triggers (ALTER TABLE ... DISABLE TRIGGER) or skip the decoy tripwires. Services must
connect as their restricted role (ipn_clearing, ipn_sealer, ipn_alias, ipn_readonly);
DDL runs only through the signed, dual-approved migration pipeline.
"""
from __future__ import annotations


class UnsafeRuntimeRole(RuntimeError):
    pass


def runtime_role_issues(conn) -> list[str]:
    issues: list[str] = []
    row = conn.execute("""SELECT r.rolname, r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb
                          FROM pg_roles r WHERE r.rolname = current_user""").fetchone()
    name, superuser, bypass, createrole, createdb = row
    if superuser:
        issues.append(f"{name} is a superuser")
    if bypass:
        issues.append(f"{name} can bypass row-level security")
    if createrole:
        issues.append(f"{name} can create roles")
    if createdb:
        issues.append(f"{name} can create databases")
    owned = conn.execute("""SELECT count(*) FROM pg_tables
                            WHERE schemaname IN ('ipn', 'ipn_decoy') AND pg_has_role(current_user, tableowner, 'USAGE')""").fetchone()[0]
    if owned:
        issues.append(f"{name} owns or inherits ownership of {owned} IPN tables (could disable triggers)")
    return issues


def assert_safe_runtime_role(pool) -> None:
    with pool.connection() as conn:
        issues = runtime_role_issues(conn)
    if issues:
        raise UnsafeRuntimeRole("; ".join(issues))
