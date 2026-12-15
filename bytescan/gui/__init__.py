"""Interface gráfica (web local) do ByteScan. Rode com `bytescan --gui`."""

from .server import GuiServer, run_gui

__all__ = ["GuiServer", "run_gui"]
