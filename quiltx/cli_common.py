"""Shared argparse helpers for quiltx CLI tools."""

from __future__ import annotations

import argparse
import os


def env_flag(name: str) -> bool:
    """Return True if env var *name* is set to a truthy value (1/true/yes/on)."""
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


API_KEY_HELP = (
    "Catalog API key (qk_...). Also accepted via QUILT_API_KEY, "
    "for the catalog whose registry is QUILT_REGISTRY_URL."
)


def add_catalog_args(
    parser: argparse.ArgumentParser,
    *,
    auth_required: bool = True,
    api_key_help: str = API_KEY_HELP,
) -> None:
    """Add standard catalog arguments to *parser*.

    Always adds:
        --catalog   Catalog DNS name or https:// URL  (dest="catalog")
        --no-prompt Suppress interactive prompts       (store_true)
        --verbose   Enable verbose output              (store_true)

    When auth_required is True also adds:
        --api-key   Catalog API key (qk_...)
    """
    parser.add_argument(
        "--catalog",
        dest="catalog",
        metavar="DNS_OR_URL",
        help="Catalog DNS name or https:// URL (e.g. example.quiltdata.com).",
    )
    if auth_required:
        parser.add_argument(
            "--api-key",
            dest="api_key",
            metavar="QK_...",
            help=api_key_help,
        )
        parser.add_argument(
            "--insecure",
            action="store_true",
            default=False,
            help=(
                "Allow plain http to a literal loopback catalog, such as "
                "http://127.0.0.1:3000, for testing local catalog builds. "
                "localhost is refused. Never persisted."
            ),
        )
    parser.add_argument(
        "--no-prompt",
        action="store_true",
        default=False,
        help="Suppress interactive prompts; fail instead.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        default=False,
        help="Enable verbose output.",
    )
