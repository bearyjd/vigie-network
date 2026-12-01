"""Entrypoint: `python -m vigie_api [serve opts]` and `python -m vigie_api tokens create|revoke`,
`python -m vigie_api evidence export DEVICE -o FILE`,
`python -m vigie_api ui-users --file PATH add|set-password|new-code|remove|list`.

Serving refuses to start without TLS unless --insecure-dev (same rule as vigie_ingest).
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from pathlib import Path

import uvicorn

from vigie_api import (
    dataset_cli,
    essential_cli,
    evidence_cli,
    pilot_digest_cli,
    pilot_report_cli,
    tokens,
    ui_users_cli,
)
from vigie_api.app import VERSION, create_app
from vigie_api.config import Settings
from vigie_api.schema import open_overrides
from vigie_api.ui_accounts import AccountsError
from vigie_ingest.db import iso_utc

DEFAULT_LIMIT_CONCURRENCY = 64
DEFAULT_KEEPALIVE_S = 5
CLI_PRINCIPAL = "cli"


def _serve_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vigie-api")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8444)
    parser.add_argument("--tls-cert", default=os.environ.get("VIGIE_TLS_CERT"))
    parser.add_argument("--tls-key", default=os.environ.get("VIGIE_TLS_KEY"))
    parser.add_argument(
        "--insecure-dev",
        action="store_true",
        default=os.environ.get("VIGIE_INSECURE_DEV") == "1",
        help="serve plain HTTP (development only)",
    )
    parser.add_argument("--limit-concurrency", type=int, default=DEFAULT_LIMIT_CONCURRENCY)
    parser.add_argument("--timeout-keep-alive", type=int, default=DEFAULT_KEEPALIVE_S)
    return parser


def _tokens_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vigie-api tokens")
    parser.add_argument("--data-dir", default=None, help="default: $VIGIE_DATA_DIR")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="create an app token (printed once)")
    create.add_argument("--id", dest="token_id", default=None, help="label [A-Za-z0-9_-]{1,32}")
    privileges = create.add_mutually_exclusive_group()
    privileges.add_argument(
        "--rules-write", action="store_true", help="grant control-app rules:write privilege"
    )
    privileges.add_argument(
        "--read-only", action="store_true", help="create a readonly GUI/observation token"
    )
    revoke = sub.add_parser("revoke", help="revoke a token by id")
    revoke.add_argument("token_id")
    return parser


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv
    previous = os.umask(0o077)  # everything this process creates (overrides.db + WAL) is private
    try:
        if args_list[:1] == ["tokens"]:
            return _tokens_main(args_list[1:])
        if args_list[:1] == ["evidence"]:
            return evidence_cli.main(args_list[1:], VERSION)
        if args_list[:1] == ["essential"]:
            return essential_cli.main(args_list[1:])
        if args_list[:1] == ["dataset"]:
            return dataset_cli.main(args_list[1:])
        if args_list[:1] == ["pilot-digest"]:
            return pilot_digest_cli.main(args_list[1:])
        if args_list[:1] == ["pilot-report"]:
            return pilot_report_cli.main(args_list[1:])
        if args_list[:1] == ["ui-users"]:
            return ui_users_cli.main(args_list[1:])
        return _serve_main(args_list)
    finally:
        os.umask(previous)


def _serve_main(argv: list[str]) -> int:
    args = _serve_parser().parse_args(argv)
    if args.tls_cert or args.tls_key:
        if not (args.tls_cert and args.tls_key):
            return _refuse("--tls-cert and --tls-key must be given together")
        missing = [p for p in (args.tls_cert, args.tls_key) if not Path(p).is_file()]
        if missing:
            return _refuse(f"TLS file(s) not found: {missing}")
    elif not args.insecure_dev:
        return _refuse("TLS is required: pass --tls-cert/--tls-key (or --insecure-dev for dev)")
    settings = Settings.from_env()
    try:
        app = create_app(settings)
    except AccountsError as exc:
        return _refuse(f"sign-in accounts file: {exc}")
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        limit_concurrency=args.limit_concurrency,
        timeout_keep_alive=args.timeout_keep_alive,
        ssl_certfile=args.tls_cert,
        ssl_keyfile=args.tls_key,
        # with sign-in on, no X-Forwarded-For may change the source that failures count against
        proxy_headers=settings.ui_login_file is None,
    )
    return 0


def _tokens_main(argv: list[str]) -> int:
    args = _tokens_parser().parse_args(argv)
    settings = Settings.from_env()
    if args.data_dir:  # an explicit --data-dir wins over VIGIE_OVERRIDES_PATH
        settings = Settings(data_dir=Path(args.data_dir))
    conn = open_overrides(settings.overrides_path)
    try:
        if args.command == "create":
            return _create_token(
                conn, args.token_id, rules_write=args.rules_write, read_only=args.read_only
            )
        return _revoke_token(conn, args.token_id)
    finally:
        conn.close()


def _create_token(
    conn: sqlite3.Connection,
    label: str | None,
    *,
    rules_write: bool = False,
    read_only: bool = False,
) -> int:
    conn.execute("BEGIN IMMEDIATE")
    try:
        token_id, token = tokens.create_token(
            conn,
            label,
            rules_write=rules_write,
            scope="read-only" if read_only else tokens.SCOPE_APP,
        )
        tokens.audit(conn, CLI_PRINCIPAL, "token.create", token_id, iso_utc(time.time()))
        conn.execute("COMMIT")
    except (ValueError, sqlite3.IntegrityError) as exc:
        conn.execute("ROLLBACK")
        reason = (
            "a token with that id already exists"
            if isinstance(exc, sqlite3.IntegrityError)
            else str(exc)
        )
        print(f"vigie-api: {reason}", file=sys.stderr)
        return 2
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    print(f"token id: {token_id}", file=sys.stderr)
    print(token)
    return 0


def _revoke_token(conn: sqlite3.Connection, token_id: str) -> int:
    conn.execute("BEGIN IMMEDIATE")
    try:
        revoked = tokens.revoke_token(conn, token_id)
        if revoked:
            tokens.audit(conn, CLI_PRINCIPAL, "token.revoke", token_id, iso_utc(time.time()))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    if not revoked:
        print("vigie-api: no such token id", file=sys.stderr)
        return 1
    return 0


def _refuse(reason: str) -> int:
    print(f"vigie-api: refusing to start: {reason}", file=sys.stderr)
    return 2
