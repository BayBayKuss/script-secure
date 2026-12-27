@app.get("/probe")
def probe():
    host = request.args.get("host", "")
    return os.popen("ping -c 1 " + host).read() # VULN:CWE-78
