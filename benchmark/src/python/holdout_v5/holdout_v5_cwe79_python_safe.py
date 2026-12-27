@app.get("/greeting")
def greeting():
    name = html.escape(request.args.get("name", ""))
    return Response(f"<h2>Hello {name}</h2>", mimetype="text/html")
