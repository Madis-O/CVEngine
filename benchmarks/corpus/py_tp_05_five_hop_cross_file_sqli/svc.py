import repo
def get_account(cursor, v):
    return repo.find_acc(cursor, v)
