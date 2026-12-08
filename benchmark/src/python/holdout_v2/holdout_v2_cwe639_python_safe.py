@app.get('/api/invoices/<int:invoice_id>')
def invoice(invoice_id):
    row = db.execute('SELECT id,total FROM invoices WHERE id = ? AND owner_id = ?',
                     (invoice_id, session['user_id'])).fetchone()
    if row is None: return jsonify(error='missing'), 404
    return jsonify(dict(row))
