app.get("/invoices/:id", async (req, res) => {
  const invoice = await Invoice.findByPk(req.params.id); // VULN:CWE-639
  res.json(invoice);
});
