from flask import Flask, jsonify, session
app = Flask(__name__)

@app.get('/api/projects/<int:project_id>')
def get_project(project_id):
    row = db.execute('SELECT id, name FROM projects WHERE id = ? AND owner_id = ?',
                     (project_id, session['user_id'])).fetchone()
    if row is None:
        return jsonify(error='missing'), 404
    return jsonify(dict(row))
