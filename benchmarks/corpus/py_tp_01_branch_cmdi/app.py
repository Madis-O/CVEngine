import os
def run_report(request, mode):
    cmd = 'echo ok'
    if mode == 'custom':
        cmd = request.args.get('cmd')
    elif mode == 'daily':
        cmd = 'echo daily'
    os.system(cmd)
