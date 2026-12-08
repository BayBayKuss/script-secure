from flask import request
@app.get('/users')
def lookup():
    email = request.args['email']
    sql = f"SELECT id,email FROM users WHERE email = '{email}'"
    return jsonify(db.execute(sql).fetchall())  # VULN:CWE-89
