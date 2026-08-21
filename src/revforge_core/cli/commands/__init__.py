"""CLI command handlers for RevForge Core."""

from revforge_core.cli.commands.analyze import analyze_command
from revforge_core.cli.commands.diff import diff_command
from revforge_core.cli.commands.export import export_command
from revforge_core.cli.commands.functions import functions_command
from revforge_core.cli.commands.identify import identify_command
from revforge_core.cli.commands.inspect import inspect_command
from revforge_core.cli.commands.query import query_command
from revforge_core.cli.commands.scan import scan_command
from revforge_core.cli.commands.strings import strings_command
from revforge_core.cli.commands.tui import tui_command
from revforge_core.cli.commands.verify import verify_command
from revforge_core.cli.commands.xrefs import xrefs_command

__all__ = [
    "analyze_command",
    "diff_command",
    "export_command",
    "functions_command",
    "identify_command",
    "inspect_command",
    "query_command",
    "scan_command",
    "strings_command",
    "tui_command",
    "verify_command",
    "xrefs_command",
]
