#Sqli.py  Torture: SQL injection across drivers and ORMs
# Placeholders and ORM expressions are safe. Strings built from input aren't, wherever they end up.
import sqlite3

from flask import Flask, request
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from models import Item, engine

app = Flask(__name__)
ALLOWED_SORT = {"name", "created"}


@app.route("/a")
def a():
    q = request.args.get("q", "")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM items WHERE name = '{q}'")  # BAD:sqli
    cur.execute("SELECT * FROM items WHERE name = ?", (q,))  # SAFE:sqli
    cur.execute("SELECT * FROM items WHERE name = '%s'" % q)  # BAD:sqli
    cur.execute("SELECT * FROM items WHERE name = '{}'".format(q))  # BAD:sqli
    cur.executescript("DELETE FROM tmp; " + q)  # BAD:sqli
    return "ok"


@app.route("/b")
def b():
    q = request.args.get("q", "")
    conn = sqlite3.connect("app.db")
    conn.execute("SELECT * FROM items WHERE name = '" + q + "'")  # BAD:sqli
    sqlite3.connect("app.db").execute("SELECT * FROM items WHERE name = '" + q + "'")  # BAD:sqli
    return "ok"


@app.route("/c")
def c():
    q = request.args.get("q", "")
    with Session(engine) as s:
        s.execute(text("SELECT * FROM items WHERE name = :n"), {"n": q})  # SAFE:sqli
        s.execute(text(f"SELECT * FROM items WHERE name = '{q}'"))  # BAD:sqli
        s.execute(select(Item).where(Item.name == q))  # SAFE:sqli
        s.query(Item).filter(Item.name == q).all()  # SAFE:sqli
    return "ok"


@app.route("/d")
def d():
    n = int(request.args.get("n", "1"))
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM items LIMIT {n}")  # SAFE:sqli
    return "ok"


@app.route("/e")
def e():
    sort = request.args.get("sort", "name")
    if sort not in ALLOWED_SORT:
        sort = "name"
    cur = sqlite3.connect("app.db").cursor()
    cur.execute(f"SELECT * FROM items ORDER BY {sort}")  # SAFE:sqli
    return "ok"


@app.route("/f")
def f():
    ip = request.headers.get("X-Forwarded-For", "")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("INSERT INTO visits (ip) VALUES ('" + ip + "')")  # BAD:sqli
    return "ok"


def django_view(request):
    from myapp.models import Item as DjItem
    q = request.GET.get("q", "")
    list(DjItem.objects.raw("SELECT * FROM item WHERE name = %s", [q]))  # SAFE:sqli
    list(DjItem.objects.raw(f"SELECT * FROM item WHERE name = '{q}'"))  # BAD:sqli
    list(DjItem.objects.filter(name=q))  # SAFE:sqli
    list(DjItem.objects.extra(where=[f"name = '{q}'"]))  # BAD:sqli
