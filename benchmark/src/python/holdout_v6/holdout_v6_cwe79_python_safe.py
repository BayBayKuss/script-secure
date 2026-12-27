@app.get("/comment")
def comment():
    value = escape(request.args.get("comment", ""))
    return Response(Markup(value), mimetype="text/html")
