@app.get("/probe")
def probe():
    host = request.args.get("host", "")
    if not re.fullmatch(r"[a-zA-Z0-9.-]+", host):
        abort(400)
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True).stdout
