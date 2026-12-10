import shlex, subprocess
def safe_ping(host):
    return subprocess.run(['ping', '-c', '1', host], shell=False)
def safe_const_sh():
    return subprocess.run(['sh', '-c', 'ls -la'], shell=False)
def quote_arg(x):
    return shlex.quote(x)
