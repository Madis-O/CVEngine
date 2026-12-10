import html, re, requests, yaml
from defusedxml import ElementTree as ET
from markupsafe import Markup
def parse_all(raw, uid):
    ET.fromstring(raw)
    yaml.safe_load(raw)
    Markup(html.escape(raw))
    re.compile(re.escape(raw))
    clean = int(uid)
    return requests.get(f'https://api.example.com/users/{clean}')
