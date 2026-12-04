"""Render blog/dkim-census.md to blog/index.html: uv run --with markdown python blog/render.py blog/dkim-census.md blog/index.html"""
import re
import sys
from pathlib import Path

import markdown

src = Path(sys.argv[1]); md = src.read_text()
fm = dict(re.findall(r'^(\w+):\s*"?(.*?)"?$', md.split("---")[1], re.MULTILINE)); body = md.split("---", 2)[2]
html = markdown.markdown(body, extensions=["extra"])
html = re.sub(r'(?:<p>)?<img alt="([^"]*)" src="([^"]*)" ?/?>(?:</p>)?', r'<figure><img src="\2" alt="\1"><figcaption>\1</figcaption></figure>', html)
page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{fm['title']}</title><meta name="description" content="DKIM Census 2026: 1024-bit and shared email keys across the top million websites, and how to fix yours.">
<style>
body{{margin:0;background:#fafaf7;color:#111;font:19px/1.6 Georgia,"Iowan Old Style",serif}}
main{{max-width:720px;margin:0 auto;padding:56px 20px 96px}}
.kicker{{font:700 14px system-ui,sans-serif;letter-spacing:.05em;text-transform:uppercase;color:#1f4fd1}}
h1{{font:800 40px/1.12 system-ui,-apple-system,sans-serif;margin:10px 0 8px}}
.by{{font:15px system-ui,sans-serif;color:#555;margin-bottom:36px}}
h2{{font:800 26px/1.2 system-ui,-apple-system,sans-serif;margin:44px 0 10px}}
code{{font:15px ui-monospace,Menlo,monospace;background:#efede6;padding:2px 5px;border-radius:5px}}
figure{{margin:26px 0}} figure img{{width:100%;border:1px solid #e4e2dc;border-radius:12px;background:#fff}}
figcaption{{font:14px system-ui,sans-serif;color:#555;margin-top:6px}}
li{{margin:8px 0}} a{{color:#1f4fd1}} strong{{font-weight:700}}
.cta{{font:700 18px system-ui,sans-serif;display:inline-block;background:#1f4fd1;color:#fff;padding:12px 20px;border-radius:10px;text-decoration:none;margin:6px 0}}
</style></head><body><main>
<div class="kicker">DKIM Census 2026</div><h1>{fm['title']}</h1><div class="by">{fm['author']} · December 2026</div>
{html}
<p><a class="cta" href="../site/check/">Check your domain</a></p>
</main></body></html>"""
Path(sys.argv[2]).write_text(page)
