import sqlite3


def lookup(user_id):
    db = sqlite3.connect('app.db')
    return db.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchall()
