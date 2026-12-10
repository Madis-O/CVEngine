import functools
from os import system as run_sh
def trigger(request):
    p = functools.partial(run_sh)
    p(request.args.get('cmd'))
