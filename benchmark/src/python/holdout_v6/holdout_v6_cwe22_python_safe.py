@app.get("/assets/<name>")
def asset(name):
    root = os.path.realpath(ASSET_ROOT)
    target = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, target]) != root:
        abort(400)
    return send_file(target)
