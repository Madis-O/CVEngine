import os
def count_lines(repo_path):
    total = 0
    for dirpath, _, files in os.walk(repo_path):
        for fn in files:
            with open(os.path.join(dirpath, fn)) as h:
                total += len(h.readlines())
    return total
