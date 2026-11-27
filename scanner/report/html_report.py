from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape


def write_html(result, path):
    # Autoescape is essential: finding text includes content that came from the target.
    env = Environment(loader=FileSystemLoader(Path(__file__).parent),
                      autoescape=select_autoescape(["html"]))
    html = env.get_template("template.html").render(data=result.to_dict())
    path.write_text(html, encoding="utf-8")