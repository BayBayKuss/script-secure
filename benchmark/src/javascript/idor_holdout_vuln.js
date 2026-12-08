app.get('/api/documents/:id', requireLogin, async (req, res) => {
  const document = await Document.findByPk(req.params.id);
  if (!document) return res.sendStatus(404);
  res.json({ id: document.id, text: document.text }); // VULN:CWE-639
});
