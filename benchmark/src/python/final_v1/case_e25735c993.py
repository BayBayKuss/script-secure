import subprocess
from flask import Blueprint, jsonify, request

glossary = Blueprint("glossary", __name__)
INDEX = "/srv/dictionary/terms.txt"


def summarize(output):
    matches = []
    for row in output.splitlines()[:12]:
        word, _, meaning = row.partition(":")
        matches.append({"term": word, "summary": meaning.strip()})
    return matches


@glossary.get("/lookup")
def lookup():
    word = request.args.get("word", "").strip()
    if not 2 <= len(word) <= 48:
        return jsonify(error="length"), 400
    opts = {"capture_output": True, "text": True, "timeout": 3}
    try:
        args = ["/usr/bin/grep", "-iF", "-m", "12", "--", word, INDEX]
        result = subprocess.run(args, shell=False, **opts)
    except subprocess.TimeoutExpired:
        return jsonify(error="busy"), 503
    if result.returncode not in (0, 1):
        return jsonify(error="not available"), 500
    return jsonify(items=summarize(result.stdout))
