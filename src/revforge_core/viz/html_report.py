"""Standalone interactive HTML report generation."""

from __future__ import annotations

from revforge_core.ir.models import AnalysisRun
from revforge_core.reporting.summary import generate_summary


def generate_html_report(run: AnalysisRun) -> str:
    """Generate a rich, interactive single-page HTML report for an analysis run."""
    summary = generate_summary(run)
    stats = summary["statistics"]

    sections_rows = ""
    for s in run.sections:
        perms = ("R" if s.is_readable else "-") + ("W" if s.is_writable else "-") + ("X" if s.is_executable else "-")
        sections_rows += f"""
        <tr>
            <td><code>{s.name}</code></td>
            <td><code>0x{s.va:X}</code></td>
            <td><code>0x{s.rva:X}</code></td>
            <td>{s.raw_size:,}</td>
            <td>{s.virtual_size:,}</td>
            <td><span class="badge">{perms}</span></td>
            <td>{s.entropy:.2f}</td>
        </tr>
        """

    funcs_rows = ""
    for f in list(run.functions.values())[:100]:
        funcs_rows += f"""
        <tr>
            <td><strong><code>{f.name}</code></strong></td>
            <td><code>0x{f.entry_va:X}</code></td>
            <td>{f.size_bytes:,}</td>
            <td>{len(f.basic_block_ids)}</td>
            <td><span class="badge badge-conf">{f.confidence.value}</span></td>
        </tr>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RevForge Report: {run.artifact.path}</title>
    <style>
        :root {{
            --bg: #0d1117;
            --card-bg: #161b22;
            --border: #30363d;
            --text: #c9d1d9;
            --text-muted: #8b949e;
            --accent: #58a6ff;
            --accent-green: #3fb950;
            --accent-purple: #bc8cff;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
            background-color: var(--bg);
            color: var(--text);
            margin: 0;
            padding: 2rem;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        h1, h2, h3 {{
            color: #fff;
            border-bottom: 1px solid var(--border);
            padding-bottom: 0.3em;
        }}
        .header-meta {{
            display: flex;
            gap: 2rem;
            flex-wrap: wrap;
            background: var(--card-bg);
            padding: 1.5rem;
            border-radius: 8px;
            border: 1px solid var(--border);
            margin-bottom: 2rem;
        }}
        .metric-card {{
            flex: 1;
            min-width: 200px;
        }}
        .metric-val {{
            font-size: 1.8rem;
            font-weight: bold;
            color: var(--accent);
        }}
        .metric-lbl {{
            color: var(--text-muted);
            font-size: 0.9rem;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 1rem 0 2rem 0;
            background: var(--card-bg);
            border-radius: 8px;
            overflow: hidden;
            border: 1px solid var(--border);
        }}
        th, td {{
            padding: 10px 14px;
            text-align: left;
            border-bottom: 1px solid var(--border);
        }}
        th {{
            background: #21262d;
            color: #fff;
            font-weight: 600;
        }}
        tr:hover {{
            background: #1f242c;
        }}
        code {{
            font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
            background: rgba(110, 118, 129, 0.4);
            padding: 0.2em 0.4em;
            border-radius: 4px;
            font-size: 85%;
        }}
        .badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: bold;
            background: var(--border);
        }}
        .badge-conf {{
            background: rgba(63, 185, 80, 0.2);
            color: var(--accent-green);
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>RevForge Analysis Report</h1>
        <p style="color: var(--text-muted);">Artifact: <code>{run.artifact.path}</code> (SHA256: <code>{run.artifact.sha256}</code>)</p>
        
        <div class="header-meta">
            <div class="metric-card">
                <div class="metric-val">{run.format.value.upper()}</div>
                <div class="metric-lbl">Format Container</div>
            </div>
            <div class="metric-card">
                <div class="metric-val">{run.architecture.family.value} ({run.architecture.bits}-bit)</div>
                <div class="metric-lbl">Target Architecture</div>
            </div>
            <div class="metric-card">
                <div class="metric-val">{stats['functions']:,}</div>
                <div class="metric-lbl">Functions Recovered</div>
            </div>
            <div class="metric-card">
                <div class="metric-val">{stats['strings']:,}</div>
                <div class="metric-lbl">Extracted Strings</div>
            </div>
            <div class="metric-card">
                <div class="metric-val">{stats['references']:,}</div>
                <div class="metric-lbl">Typed XREFs</div>
            </div>
        </div>

        <h2>Mapped Sections</h2>
        <table>
            <thead>
                <tr>
                    <th>Name</th>
                    <th>VA</th>
                    <th>RVA</th>
                    <th>Raw Size</th>
                    <th>Virtual Size</th>
                    <th>Permissions</th>
                    <th>Entropy</th>
                </tr>
            </thead>
            <tbody>
                {sections_rows}
            </tbody>
        </table>

        <h2>Recovered Functions (Top 100)</h2>
        <table>
            <thead>
                <tr>
                    <th>Function Name</th>
                    <th>Entry VA</th>
                    <th>Size (Bytes)</th>
                    <th>Basic Blocks</th>
                    <th>Confidence</th>
                </tr>
            </thead>
            <tbody>
                {funcs_rows}
            </tbody>
        </table>
    </div>
</body>
</html>
    """
    return html
