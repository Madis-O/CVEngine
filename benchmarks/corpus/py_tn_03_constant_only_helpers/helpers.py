import os, requests
def query_table(cursor, tbl):
    return cursor.execute(f'SELECT COUNT(*) FROM {tbl}')
def run_task(cmd):
    os.system(cmd)
def fetch_ep(url):
    return requests.get(url)
