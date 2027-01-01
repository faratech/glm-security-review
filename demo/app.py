# Shifts every line below, to test that known findings are still recognized
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get('/user')
def user():
    db = sqlite3.connect('app.db')
    query = "SELECT * FROM users WHERE name = '" + request.args['name'] + "'"
    return str(db.execute(query).fetchall())
