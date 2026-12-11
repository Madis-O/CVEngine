#Path.py  Torture: path traversal
# Joining input into a path is the bug. basename/secure_filename, containment checks and ids fix it.
import os
import uuid
from pathlib import Path

from flask import Flask, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)
BASE = "/srv/uploads"
BASE_P = Path("/srv/uploads")


@app.route("/a")
def a():
    name = request.args.get("name", "")
    with open(os.path.join(BASE, name)) as fh:  # BAD:path
        return fh.read()


@app.route("/b")
def b():
    name = request.args.get("name", "")
    with open(os.path.join(BASE, os.path.basename(name))) as fh:  # SAFE:path
        return fh.read()


@app.route("/c")
def c():
    name = request.args.get("name", "")
    with open(os.path.join(BASE, secure_filename(name))) as fh:  # SAFE:path
        return fh.read()


@app.route("/d")
def d():
    name = request.args.get("name", "")
    full = os.path.realpath(os.path.join(BASE, name))
    if not full.startswith(BASE + os.sep):
        return "nope", 403
    with open(full) as fh:  # SAFE:path
        return fh.read()


@app.route("/e")
def e():
    name = request.args.get("name", "")
    return send_file(os.path.join(BASE, name))  # BAD:path SAFE:xss


@app.route("/f")
def f():
    name = request.args.get("name", "")
    return send_from_directory(BASE, name)  # SAFE:path SAFE:xss


@app.route("/g")
def g():
    name = request.args.get("name", "")
    return (BASE_P / name).read_text()  # BAD:path


@app.route("/h")
def h():
    name = request.args.get("name", "")
    target = (BASE_P / name).resolve()
    if not target.is_relative_to(BASE_P):
        return "nope", 403
    return target.read_text()  # SAFE:path


@app.route("/i", methods=["POST"])
def i():
    up = request.files["file"]
    up.save(os.path.join(BASE, up.filename))  # BAD:path
    up.save(os.path.join(BASE, secure_filename(up.filename)))  # SAFE:path
    up.save(os.path.join(BASE, uuid.uuid4().hex))  # SAFE:path
    return "ok"


@app.route("/j/<int:doc_id>")
def j(doc_id):
    with open(os.path.join(BASE, f"{doc_id}.txt")) as fh:  # SAFE:path
        return fh.read()


@app.route("/k")
def k():
    name = request.args.get("name", "")
    os.remove(os.path.join(BASE, name))  # BAD:path
    return "ok"
