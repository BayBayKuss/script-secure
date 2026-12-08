from flask import request
@app.get('/ping')
def ping():
    host = request.args['host']
    if not valid_host(host): abort(400)
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, check=False)
    return result.stdout
