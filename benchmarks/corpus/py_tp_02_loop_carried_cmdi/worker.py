import os
def batch_ping(request):
    hosts = request.args.getlist('h')
    acc = ''
    for h in hosts:
        acc += f' {h}'
    os.system('ping -c 1' + acc)
