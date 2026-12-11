#Deser_ssti_xxe_code.py  Torture: deserialization, SSTI, XXE, code exec
# Safe loaders/parsers and sandboxes stay quiet, the real thing fires.
import ast
import json
import marshal
import pickle
import xml.etree.ElementTree as ET

import yaml
from defusedxml import ElementTree as DET
from flask import Flask, render_template_string, request
from jinja2 import Environment, Template
from jinja2.sandbox import SandboxedEnvironment
from lxml import etree

app = Flask(__name__)


@app.route("/deser", methods=["POST"])
def deser():
    raw = request.get_data()
    pickle.loads(raw)  # BAD:deser
    marshal.loads(raw)  # BAD:deser
    json.loads(raw)  # SAFE:deser
    yaml.load(raw, Loader=yaml.Loader)  # BAD:deser
    yaml.load(raw, Loader=yaml.SafeLoader)  # SAFE:deser
    yaml.safe_load(raw)  # SAFE:deser
    return "ok"


@app.route("/ssti")
def ssti():
    tpl = request.args.get("tpl", "")
    name = request.args.get("name", "")
    render_template_string(tpl)  # BAD:ssti
    Template(tpl).render()  # BAD:ssti
    Environment().from_string(tpl).render()  # BAD:ssti
    SandboxedEnvironment().from_string(tpl).render()  # SAFE:ssti
    Template("Hello {{ n }}").render(n=name)  # SAFE:ssti
    return "ok"


@app.route("/xxe", methods=["POST"])
def xxe():
    raw = request.get_data()
    etree.fromstring(raw)  # BAD:xxe
    etree.fromstring(raw, parser=etree.XMLParser(resolve_entities=False, no_network=True))  # SAFE:xxe
    ET.fromstring(raw)  # SAFE:xxe
    DET.fromstring(raw)  # SAFE:xxe
    return "ok"


@app.route("/code")
def code():
    expr = request.args.get("expr", "")
    eval(expr)  # BAD:codeinj
    exec("print(" + expr + ")")  # BAD:codeinj
    ast.literal_eval(expr)  # SAFE:codeinj
    eval(compile(expr, "<x>", "eval"))  # BAD:codeinj
    n = int(expr)
    eval(f"{n} + 1")  # SAFE:codeinj
    return "ok"
