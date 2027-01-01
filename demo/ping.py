import os
from flask import Flask, request

app = Flask(__name__)


@app.get('/ping')
def ping():
    return os.popen('ping -c 1 ' + request.args['host']).read()
