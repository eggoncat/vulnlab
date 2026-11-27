import re
from datetime import datetime
from pathlib import Path

from scanner.report.html_report import write_html
from scanner.report.json_report import write_json


def write_reports(result, out_dir, label=None):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    label = label or datetime.now().strftime("sentinel_%Y%m%d_%H%M%S")
    label = re.sub(r"[^A-Za-z0-9_.-]", "_", label)  # no path tricks in file names
    json_path, html_path = out / f"{label}.json", out / f"{label}.html"
    write_json(result, json_path)
    write_html(result, html_path)
    return json_path, html_path