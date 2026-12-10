import db
def find_acc(cursor, v):
    return db.exec_raw(cursor, v)
