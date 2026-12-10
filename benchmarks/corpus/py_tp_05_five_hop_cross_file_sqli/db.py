def exec_raw(cursor, q):
    return cursor.execute(f'SELECT * FROM accounts WHERE id = {q}')
