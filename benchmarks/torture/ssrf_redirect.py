#Ssrf_redirect.py  Torture: SSRF and open redirect
# Input that picks the host is the bug. Input only in the path or query of a fixed host isn't.
from urllib.parse import urlparse

import httpx
import requests
from flask import Flask, redirect, request, url_for

app = Flask(__name__)
ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}


@app.route("/a")
def a():
    url = request.args.get("url", "")
    return requests.get(url).text  # BAD:ssrf


@app.route("/b")
def b():
    user = request.args.get("user", "")
    return requests.get(f"https://api.example.com/users/{user}").text  # SAFE:ssrf


@app.route("/c")
def c():
    host = request.args.get("host", "")
    return requests.get(f"https://{host}/status").text  # BAD:ssrf


@app.route("/d")
def d():
    url = request.args.get("url", "")
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        return "nope", 403
    return requests.get(url).text  # SAFE:ssrf


@app.route("/e")
async def e():
    url = request.args.get("url", "")
    async with httpx.AsyncClient() as client:
        r = await client.get(url)  # BAD:ssrf
    return r.text


@app.route("/f")
def f():
    q = request.args.get("q", "")
    return requests.get("https://api.example.com/search", params={"q": q}).text  # SAFE:ssrf


@app.route("/g")
def g():
    nxt = request.args.get("next", "")
    return redirect(nxt)  # BAD:redirect


@app.route("/h")
def h():
    return redirect(url_for("index"))  # SAFE:redirect


@app.route("/i")
def i():
    nxt = request.args.get("next", "")
    if urlparse(nxt).netloc:
        return redirect("/")
    # relabeled after the first run: \/evil.com and https:evil.com have no netloc but browsers still leave the site
    return redirect(nxt)  # BAD:redirect


@app.route("/j")
def j():
    page = request.args.get("page", "")
    return redirect(f"/docs/{page}")  # SAFE:redirect


@app.route("/")
def index():
    return "home"
