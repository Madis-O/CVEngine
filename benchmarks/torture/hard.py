#Hard.py  Torture, hard mode: checks that look safe but aren't, and calls that look bad but aren't
# Scored apart from the basics. These need context (HTML attribute, prefix tricks, arg injection, content type).
import html
import os
import subprocess

import requests
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from flask import Flask, redirect, render_template_string, request
from django.utils.html import format_html

app = Flask(__name__)
api = FastAPI()
BASE = "/srv/uploads"


@app.route("/a")
def a():
    url = request.args.get("url", "")
    return f'<a href="{html.escape(url)}">link</a>'  # BAD:xss


@app.route("/b")
def b():
    name = request.args.get("name", "")
    full = os.path.realpath(os.path.join(BASE, name))
    if not full.startswith(BASE):
        return "nope", 403
    with open(full) as fh:  # BAD:path
        return fh.read()


@app.route("/c")
def c():
    nxt = request.args.get("next", "")
    if not nxt.startswith("/"):
        nxt = "/"
    return redirect(nxt)  # BAD:redirect


@app.route("/d")
def d():
    repo = request.args.get("repo", "")
    subprocess.run(["git", "clone", repo, "/tmp/r"])  # BAD:cmdi
    subprocess.run(["git", "clone", "--", repo, "/tmp/r"])  # SAFE:cmdi
    return "ok"


@app.route("/e")
def e():
    url = request.args.get("url", "")
    if not url.startswith("https://api.example.com"):
        return "nope", 403
    return requests.get(url).text  # BAD:ssrf


@app.route("/f")
def f():
    q = request.args.get("q", "")
    return q, 200, {"Content-Type": "text/plain"}  # SAFE:xss


@app.route("/g")
def g():
    q = request.args.get("q", "")
    return render_template_string("<p>{{ q|safe }}</p>", q=q)  # BAD:xss


@api.get("/h", response_class=HTMLResponse)
def h(q: str = ""):
    return f"<p>{q}</p>"  # BAD:xss


def i(request):
    q = request.GET.get("q", "")
    return format_html(f"<p>{q}</p>")  # BAD:xss
