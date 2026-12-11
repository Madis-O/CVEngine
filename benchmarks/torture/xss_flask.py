#Xss_flask.py  Torture: what a Flask route actually sends to the browser
# Flask sends a returned str as text/html. Other response types, escapes and templates don't.
import html

import bleach
from flask import Blueprint, Flask, Response, escape, jsonify, make_response, render_template, render_template_string, request
from flask.views import MethodView
from markupsafe import Markup

app = Flask(__name__)
bp = Blueprint("bp", __name__)


@app.route("/a")
def a():
    q = request.args.get("q", "")
    return f"<p>{q}</p>"  # BAD:xss


@app.route("/b")
def b():
    q = request.args.get("q", "")
    return "<p>" + html.escape(q) + "</p>"  # SAFE:xss


@app.route("/c")
def c():
    q = request.args.get("q", "")
    return make_response("<p>%s</p>" % q)  # BAD:xss


@app.route("/d")
def d():
    q = request.args.get("q", "")
    return Response(q, mimetype="text/plain")  # SAFE:xss


@app.route("/e")
def e():
    q = request.args.get("q", "")
    return Response(q, mimetype="application/json")  # SAFE:xss


@app.route("/f")
def f():
    q = request.args.get("q", "")
    return Response("<b>" + q + "</b>")  # BAD:xss


@app.route("/g")
def g():
    q = request.args.get("q", "")
    return jsonify(result=q)  # SAFE:xss


@app.route("/h")
def h():
    q = request.args.get("q", "")
    return {"result": q}  # SAFE:xss


@app.route("/i")
def i():
    q = request.args.get("q", "")
    return render_template("page.html", q=q)  # SAFE:xss


@app.route("/j")
def j():
    q = request.args.get("q", "")
    return render_template_string("<p>{{ q }}</p>", q=q)  # SAFE:xss SAFE:ssti


@app.route("/k")
def k():
    q = request.args.get("q", "")
    return Markup("<p>" + q + "</p>")  # BAD:xss


@app.route("/l")
def l_view():
    q = request.args.get("q", "")
    return Markup("<p>{}</p>").format(q)  # SAFE:xss


@app.route("/m")
def m():
    q = request.args.get("q", "")
    return "<p>" + str(escape(q)) + "</p>"  # SAFE:xss


@app.route("/n")
def n():
    q = request.args.get("q", "")
    return bleach.clean(q)  # SAFE:xss


@app.route("/o/<name>")
def o(name):
    return f"<h1>{name}</h1>"  # BAD:xss


@app.route("/p/<int:pid>")
def p(pid):
    return f"<h1>{pid}</h1>"  # SAFE:xss


@app.route("/q")
def q_view():
    n = int(request.args.get("n", "0"))
    return f"<p>{n}</p>"  # SAFE:xss


@app.route("/r", methods=["POST"])
def r():
    body = request.get_json()
    return "<p>" + body["comment"] + "</p>"  # BAD:xss


@app.route("/s")
def s():
    ua = request.headers.get("User-Agent", "")
    return f"<p>Your browser: {ua}</p>"  # BAD:xss


@app.route("/t")
def t():
    name = request.cookies.get("name", "")
    return make_response(f"<p>Hi {name}</p>")  # BAD:xss


@bp.route("/u")
def u():
    q = request.args.get("q", "")
    return "<i>" + q + "</i>"  # BAD:xss


@app.route("/v")
def v():
    q = request.args.get("q", "")
    if q not in ("red", "green", "blue"):
        q = "red"
    return f"<p style='color:{q}'>hi</p>"  # SAFE:xss


@app.route("/w")
def w():
    q = request.args.get("q", "")
    q = "fixed"
    return f"<p>{q}</p>"  # SAFE:xss


class Search(MethodView):
    def get(self):
        q = request.args.get("q", "")
        return f"<p>Results for {q}</p>"  # BAD:xss


app.add_url_rule("/search", view_func=Search.as_view("search"))
