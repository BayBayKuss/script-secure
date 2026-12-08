from flask import request
@app.get('/ping')
def ping():
    host = request.args['host']
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)  # VULN:CWE-78
    return result.stdout
