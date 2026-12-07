"""Compatibility imports for the shared offline protocol implementation."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from openac_research.vendor_codec import *  # noqa: F401,F403
