import subprocess
def check_host(request):
    host = request.args.get('host')
    return subprocess.run(['/bin/sh', '-c', f'nslookup {host}'], shell=False)
