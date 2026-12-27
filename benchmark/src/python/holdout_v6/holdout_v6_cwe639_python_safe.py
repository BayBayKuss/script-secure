@app.get("/invoices/<int:invoice_id>")
def invoice(invoice_id):
    item = Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first_or_404()
    return jsonify(item.to_dict())
