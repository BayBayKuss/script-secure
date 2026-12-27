@app.get("/invoices/<int:invoice_id>")
def invoice(invoice_id):
    item = Invoice.query.get_or_404(invoice_id) # VULN:CWE-639
    return jsonify(item.to_dict())
