@app.get('/api/invoices/<int:invoice_id>')
def invoice(invoice_id):
    row = db.execute('SELECT id,total FROM invoices WHERE id = ?', (invoice_id,)).fetchone()
    if row is None: return jsonify(error='missing'), 404
    return jsonify(dict(row))  # VULN:CWE-639
