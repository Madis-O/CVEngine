#Flow_helpers.py  Torture helpers: the sinks and cleaners flow.py calls into from another file
# run_cmd is a real sink, safe_run quotes first, clean_name strips everything but letters/digits.
import os
import re
import shlex
import subprocess


def run_cmd(cmd):
    return subprocess.run(cmd, shell=True)


def safe_run(arg):
    return subprocess.run("echo " + shlex.quote(arg), shell=True)


def clean_name(value):
    return re.sub(r"[^A-Za-z0-9]", "", value)


def build_ping(host):
    return "ping -c 1 " + host


def fixed_cmd(_ignored):
    return "uptime"


class Runner:
    def __init__(self, cmd):
        self.cmd = cmd

    def go(self):
        return os.system(self.cmd)
