import os
def download(request):
    name = request.args.get('file')
    target = os.path.join('/srv/uploads', name)
    return open(file=target, mode='rb').read()
