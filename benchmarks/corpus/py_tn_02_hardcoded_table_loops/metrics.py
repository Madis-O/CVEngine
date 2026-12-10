TABLES = ['users', 'orders', 'invoices']
TABLE_MAP = {'u': 'users', 'o': 'orders'}
def row_counts(cursor):
    out = {}
    for tbl in ('users', 'sessions'):
        out[tbl] = cursor.execute(f'SELECT COUNT(*) FROM {tbl}')
    for tbl in sorted(TABLES):
        out[tbl] = cursor.execute('SELECT COUNT(*) FROM ' + tbl)
    for k, tbl in TABLE_MAP.items():
        out[k] = cursor.execute('SELECT COUNT(*) FROM {}'.format(tbl))
    return out
