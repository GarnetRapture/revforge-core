"""RevForge Core CLI application entrypoint."""

from __future__ import annotations

import typer

from revforge_core.cli.commands.analyze import analyze_command
from revforge_core.cli.commands.decompile import decompile_command
from revforge_core.cli.commands.decrypt import decrypt_command
from revforge_core.cli.commands.diff import diff_command
from revforge_core.cli.commands.export import export_command
from revforge_core.cli.commands.functions import functions_command
from revforge_core.cli.commands.identify import identify_command
from revforge_core.cli.commands.inspect import inspect_command
from revforge_core.cli.commands.query import query_command
from revforge_core.cli.commands.scan import scan_command
from revforge_core.cli.commands.strings import strings_command
from revforge_core.cli.commands.tui import tui_command
from revforge_core.cli.commands.unpack import unpack_command
from revforge_core.cli.commands.verify import verify_command
from revforge_core.cli.commands.xrefs import xrefs_command

app = typer.Typer(
    name="rfc",
    help="RFC (RevForge Core) - AI-Ready Universal Reverse Engineering Platform",
    no_args_is_help=True,
)


# Register subcommands
app.command(name="scan")(scan_command)
app.command(name="identify")(identify_command)
app.command(name="analyze")(analyze_command)
app.command(name="inspect")(inspect_command)
app.command(name="query")(query_command)
app.command(name="strings")(strings_command)
app.command(name="functions")(functions_command)
app.command(name="xrefs")(xrefs_command)
app.command(name="diff")(diff_command)
app.command(name="verify")(verify_command)
app.command(name="export")(export_command)
app.command(name="decompile")(decompile_command)
app.command(name="decrypt")(decrypt_command)
app.command(name="unpack")(unpack_command)
app.command(name="tui")(tui_command)


def main() -> None:
    app()



if __name__ == "__main__":
    main()

