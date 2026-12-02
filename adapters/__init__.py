"""Adapter registry for sms-radar."""

from __future__ import annotations

from adapters.anosim import AnosimAdapter
from adapters.base import BaseAdapter
from adapters.freeussms import FreeUSSMSAdapter
from adapters.proxied import ProxiedAdapter
from adapters.temp_number import TempNumberAdapter

ALL_ADAPTERS: dict[str, BaseAdapter] = {
    "proxied": ProxiedAdapter(),
    "temp_number": TempNumberAdapter(),
    "anosim": AnosimAdapter(),
    "freeussms": FreeUSSMSAdapter(),
}

__all__ = [
    "ALL_ADAPTERS",
    "AnosimAdapter",
    "BaseAdapter",
    "FreeUSSMSAdapter",
    "ProxiedAdapter",
    "TempNumberAdapter",
]
