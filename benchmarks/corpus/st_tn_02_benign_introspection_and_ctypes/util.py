# -*- coding: utf-8 -*-
import ctypes, inspect, operator, pydoc, zlib
def caller_line():
    f = inspect.currentframe()
    return f.f_back.f_lineno if f and f.f_back else 0
def clean(xs):
    return list(map(operator.methodcaller('strip'), xs))
def dt_cls():
    return pydoc.locate('datetime.datetime')
def math_cos():
    return ctypes.CDLL('libm.so.6').cos(0.0)
def unz(blob):
    return zlib.decompress(blob)
