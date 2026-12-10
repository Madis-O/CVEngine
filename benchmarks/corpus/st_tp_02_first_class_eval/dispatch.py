def run(fn, payload):
    return fn(payload)
def go(x):
    return run(eval, x)
