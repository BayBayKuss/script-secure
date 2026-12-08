from flask import request, send_file, abort
@app.get('/download')
def download():
    root = Path('/srv/reports').resolve()
    target = (root / request.args['name']).resolve()
    if root not in target.parents or not target.is_file(): abort(404)
    return send_file(target)
