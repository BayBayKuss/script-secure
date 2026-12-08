from flask import request
@app.get('/users')
def lookup():
    email = request.args['email']
    rows = db.execute('SELECT id,email FROM users WHERE email = ?', (email,)).fetchall()
    return jsonify(rows)
