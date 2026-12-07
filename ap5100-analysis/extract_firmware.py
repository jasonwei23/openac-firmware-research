"""Compatibility entry point for the shared read-only extractor."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from openac_research.squashfs import main


if __name__ == '__main__':
    main(ac_only=False)
