from flask import request, Markup
@app.get('/welcome')
def welcome():
    name = request.args.get('name', 'guest')
    return Markup(f"<h1>Welcome {name}</h1>")  # VULN:CWE-79
