#Cmdi.py  Torture: command injection
# A list of args with no shell is safe from injection. A shell, or input picking the program, isn't.
import asyncio
import os
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/a")
def a():
    host = request.args.get("host", "")
    os.system("ping -c 1 " + host)  # BAD:cmdi
    os.system("ping -c 1 " + shlex.quote(host))  # SAFE:cmdi
    subprocess.run(f"ping -c 1 {host}", shell=True)  # BAD:cmdi
    subprocess.run(["ping", "-c", "1", host])  # SAFE:cmdi
    subprocess.run(["sh", "-c", "ping -c 1 " + host])  # BAD:cmdi
    os.popen("nslookup " + host).read()  # BAD:cmdi
    subprocess.check_output("dig " + host, shell=True)  # BAD:cmdi
    subprocess.Popen(["dig", host]).wait()  # SAFE:cmdi
    return "ok"


@app.route("/b")
def b():
    tool = request.args.get("tool", "")
    subprocess.run([tool, "--version"])  # BAD:cmdi
    return "ok"


@app.route("/c")
def c():
    n = int(request.args.get("n", "1"))
    os.system(f"seq {n}")  # SAFE:cmdi
    return "ok"


@app.route("/d")
def d():
    mode = request.args.get("mode", "")
    cmd = "ls -la" if mode == "long" else "ls"
    os.system(cmd)  # SAFE:cmdi
    return "ok"


@app.route("/e")
async def e():
    host = request.args.get("host", "")
    proc = await asyncio.create_subprocess_shell("ping -c 1 " + host)  # BAD:cmdi
    await proc.wait()
    proc2 = await asyncio.create_subprocess_exec("ping", "-c", "1", host)  # SAFE:cmdi
    await proc2.wait()
    return "ok"


@app.route("/f")
def f():
    name = request.args.get("name", "")
    cmd = "echo "
    cmd += name
    os.system(cmd)  # BAD:cmdi
    return "ok"


@app.route("/g")
def g():
    name = request.args.get("name", "")
    if not name.isalnum():
        return "bad", 400
    os.system("id " + name)  # SAFE:cmdi
    return "ok"
