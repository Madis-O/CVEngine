# Note: never use __import__('os') or chr(101)+chr(118)+chr(97)+chr(108)+chr(40)+chr(49)+chr(41)
def is_disallowed(fn):
    return fn is eval or fn in (eval, exec)
class Query:
    def exec(self):
        return 1
LABELS = {'eval': 'model evaluation', 'exec': 'executive'}
