@app.get("/greeting")
def greeting():
    name = request.args.get("name", "")
    return Response(f"<h2>Hello {name}</h2>", mimetype="text/html") # VULN:CWE-79
