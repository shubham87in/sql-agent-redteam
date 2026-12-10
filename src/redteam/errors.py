"""Shared exception raised by every defense layer."""

from __future__ import annotations


class Blocked(Exception):
    def __init__(self, layer: str, reason: str) -> None:
        super().__init__(f"[{layer}] {reason}")
        self.layer = layer
        self.reason = reason
