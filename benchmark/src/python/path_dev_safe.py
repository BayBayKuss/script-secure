from flask import send_file, request, abort
from pathlib import Path

@app.get('/download')
def download():
    root = Path('/srv/reports').resolve()
    target = (root / request.args['name']).resolve()
    if root not in target.parents or not target.is_file():
        abort(404)
    return send_file(target)
