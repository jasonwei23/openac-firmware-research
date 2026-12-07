"""Compatibility imports for the shared offline protocol implementation."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from openac_research.wlan import *  # noqa: F401,F403
