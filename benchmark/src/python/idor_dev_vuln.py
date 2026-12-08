from flask import Flask, jsonify, session
app = Flask(__name__)

@app.get('/api/projects/<int:project_id>')
def get_project(project_id):
    row = db.execute('SELECT id, name, owner_id FROM projects WHERE id = ?', (project_id,)).fetchone()
    if row is None:
        return jsonify(error='missing'), 404
    return jsonify(dict(row))  # VULN:CWE-639
