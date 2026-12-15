"""Permite rodar com `python -m bytescan.gui`."""

import sys

from .server import run_gui

sys.exit(run_gui())
