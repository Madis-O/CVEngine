import importlib, sys
def load_plugin(name):
    return importlib.import_module(f'myapp.plugins.{name}')
def load_json():
    return importlib.import_module('json')
def current():
    return sys.modules[__name__]
