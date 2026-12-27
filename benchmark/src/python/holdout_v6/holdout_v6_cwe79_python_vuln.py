@app.get("/comment")
def comment():
    value = request.args.get("comment", "")
    return Response(Markup(value), mimetype="text/html") # VULN:CWE-79
