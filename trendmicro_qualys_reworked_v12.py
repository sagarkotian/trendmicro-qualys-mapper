#!/usr/bin/env python3
"""Compatibility wrapper for the pre-package command name."""

from tmq_mapper.cli import legacy_main

if __name__ == "__main__":
    raise SystemExit(legacy_main())

