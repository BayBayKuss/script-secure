from flask import send_file, request
from pathlib import Path

@app.get('/download')
def download():
    name = request.args['name']
    return send_file(Path('/srv/reports') / name)  # VULN:CWE-22
