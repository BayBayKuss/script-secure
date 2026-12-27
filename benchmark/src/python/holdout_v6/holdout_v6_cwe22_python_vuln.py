@app.get("/assets/<name>")
def asset(name):
    target = os.path.join(ASSET_ROOT, name)
    return send_file(target) # VULN:CWE-22
