#Flow.py  Torture: taint flow through real-world code shapes
# Cross-file calls, classes, containers, closures, decorators, loops, overwrites. Sinks are shell commands.
import functools
import os

from flask import Flask, request

from flow_helpers import Runner, build_ping, clean_name, fixed_cmd, run_cmd, safe_run

app = Flask(__name__)


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)
    return wrapper


@app.route("/a")
def a():
    run_cmd("ping " + request.args.get("h", ""))  # BAD:cmdi
    safe_run(request.args.get("h", ""))  # SAFE:cmdi
    return "ok"


@app.route("/b")
def b():
    os.system("ls " + clean_name(request.args.get("d", "")))  # SAFE:cmdi
    os.system(build_ping(request.args.get("h", "")))  # BAD:cmdi
    os.system(fixed_cmd(request.args.get("h", "")))  # SAFE:cmdi
    return "ok"


@app.route("/c")
def c():
    Runner("ping " + request.args.get("h", "")).go()  # BAD:cmdi
    return "ok"


@app.route("/d")
@login_required
def d():
    host = request.args.get("h", "")
    os.system("ping " + host)  # BAD:cmdi
    return "ok"


@app.route("/e")
def e():
    opts = {"host": request.args.get("h", ""), "count": "1"}
    os.system("ping -c " + opts["count"] + " localhost")  # SAFE:cmdi
    os.system("ping " + opts["host"])  # BAD:cmdi
    return "ok"


@app.route("/f")
def f():
    parts = ["ping"]
    parts.append(request.args.get("h", ""))
    os.system(" ".join(parts))  # BAD:cmdi
    return "ok"


@app.route("/g")
def g():
    host = request.args.get("h", "")

    def inner():
        os.system("ping " + host)  # BAD:cmdi
    inner()
    return "ok"


@app.route("/h")
def h():
    cmd = "ping "
    for x in request.args.getlist("h"):
        cmd += x + " "
    os.system(cmd)  # BAD:cmdi
    return "ok"


@app.route("/i")
def i():
    host = request.args.get("h", "")
    host = host.strip().lower()
    os.system("ping " + host)  # BAD:cmdi
    return "ok"


@app.route("/j")
def j():
    host = request.args.get("h", "")
    host = "localhost"
    os.system("ping " + host)  # SAFE:cmdi
    return "ok"


@app.route("/k")
def k():
    try:
        host = request.args["h"]
    except KeyError:
        host = "localhost"
    os.system("ping " + host)  # BAD:cmdi
    return "ok"


class Ctx:
    def __init__(self, req):
        self.host = req.args.get("h", "")

    def ping(self):
        os.system("ping " + self.host)  # BAD:cmdi


@app.route("/l")
def l_view():
    Ctx(request).ping()
    return "ok"


@app.route("/m")
def m():
    data = request.get_json() or {}
    os.system("ping " + data.get("host", ""))  # BAD:cmdi
    return "ok"


@app.route("/n")
def n():
    host = request.form["h"]
    msg = "pinging %s" % host
    print(msg)
    os.system("ping localhost")  # SAFE:cmdi
    return "ok"
