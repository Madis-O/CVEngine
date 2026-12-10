def safe_queries(cursor, session, Users, user_id):
    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
    cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))
    stmt = select(Users).where(Users.id == user_id)
    return session.execute(stmt)
