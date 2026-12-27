app.get("/documents/:id", async (req, res) => {
  const document = await Document.findByPk(req.params.id); // VULN:CWE-639
  res.json(document);
});
