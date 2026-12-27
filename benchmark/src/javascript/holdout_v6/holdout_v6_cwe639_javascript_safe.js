app.get("/invoices/:id", async (req, res) => {
  const invoice = await Invoice.findOne({ where: { id: req.params.id, ownerId: req.user.id } });
  if (!invoice) return res.sendStatus(404);
  res.json(invoice);
});
