import os
class BaseRunner:
    def __init__(self, cmd):
        self.cmd = cmd
class ShellRunner(BaseRunner):
    def execute(self):
        os.system(self.cmd)
