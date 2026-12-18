"""Shared logging helpers for scanner modules."""

from __future__ import annotations

import logging


def get_logger(name: str) -> logging.Logger:
    """Return a module logger with a package-wide default handler."""
    logger = logging.getLogger(name)
    if not logging.getLogger("vulnscan").handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s:%(name)s:%(message)s"))
        logging.getLogger("vulnscan").addHandler(handler)
        logging.getLogger("vulnscan").setLevel(logging.INFO)
    return logger
