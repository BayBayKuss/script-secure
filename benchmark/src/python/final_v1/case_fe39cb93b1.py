from pathlib import Path
from flask import Blueprint, Response, abort, request
from werkzeug.http import http_date

manuals = Blueprint("manuals", __name__)
ROOT = Path("/srv/published/manuals").resolve()


def as_text(path):
    modified = http_date(path.stat().st_mtime)
    response = Response(path.read_text(encoding="utf-8"), mimetype="text/plain")
    response.headers["Last-Modified"] = modified
    response.cache_control.max_age = 120
    return response


@manuals.get("/manual")
def manual():
    name = request.args.get("chapter", "intro")
    if not name or len(name) > 80:
        abort(400)
    chapter = (ROOT / (name + ".txt")).resolve()
    if not chapter.is_relative_to(ROOT):
        abort(404)
    if not chapter.is_file():
        abort(404)
    return as_text(chapter)
