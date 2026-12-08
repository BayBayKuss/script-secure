from flask import request, send_file
@app.get('/download')
def download():
    name = request.args['name']
    return send_file(Path('/srv/reports') / name)  # VULN:CWE-22
