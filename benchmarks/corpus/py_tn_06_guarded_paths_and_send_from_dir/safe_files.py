import os
from flask import send_from_directory, request
def guarded(filename):
    base = '/srv/uploads'
    full = os.path.abspath(os.path.join(base, filename))
    if os.path.commonpath([base, full]) != base:
        raise ValueError('blocked')
    return open(full, 'rb').read()
def static_dl():
    return send_from_directory('/srv/public', request.args.get('f'))
def read_manifest(work_dir):
    return open(os.path.join(work_dir, 'manifest.json')).read()
