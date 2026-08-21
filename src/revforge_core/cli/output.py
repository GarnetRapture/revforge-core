"""CLI output formatting supporting Rich styled rendering and AI-compatible JSON."""

from __future__ import annotations

import json
from typing import Any, List
from pydantic import BaseModel
from rich.console import Console
from rich.table import Table

console = Console()
error_console = Console(stderr=True)


class OutputFormatter:
    """Manages styled human-readable or structured JSON command output."""

    def __init__(self, json_mode: bool = False):
        self.json_mode = json_mode

    def output(self, data: Any) -> None:
        """Render data to stdout depending on json_mode."""
        if self.json_mode:
            if isinstance(data, BaseModel):
                console.print_json(data.model_dump_json())
            elif isinstance(data, (dict, list)):
                console.print_json(json.dumps(data))
            else:
                console.print_json(json.dumps({"result": data}))
        else:
            if isinstance(data, Table):
                console.print(data)
            elif isinstance(data, str):
                console.print(data)
            elif isinstance(data, BaseModel):
                console.print_json(data.model_dump_json(indent=2))
            else:
                console.print(data)

    def print_error(self, message: str) -> None:
        """Print error message to stderr with styling."""
        if self.json_mode:
            error_console.print_json(json.dumps({"error": message}))
        else:
            error_console.print(f"[bold red]Error:[/bold red] {message}")

    @staticmethod
    def create_table(title: str, columns: List[str]) -> Table:
        """Helper to create a stylized rich Table."""
        table = Table(title=title, show_lines=True)
        for col in columns:
            table.add_column(col)
        return table
