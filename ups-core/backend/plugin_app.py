"""Holds the UPS Core plugin instance shared by routes, lifecycle, and hooks."""
from __future__ import annotations

from src.plugin_sdk import Plugin

from .constants import PLUGIN_ID

plugin = Plugin(PLUGIN_ID)
