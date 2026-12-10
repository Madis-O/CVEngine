import builtins
fn = getattr(builtins, [k for k in dir(builtins) if k == 'exec'][0])
fn('x = 1')
