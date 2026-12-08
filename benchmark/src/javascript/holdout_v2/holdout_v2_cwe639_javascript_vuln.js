app.get('/api/documents/:id', requireLogin, async (req, res) => {
  const doc = await Document.findByPk(req.params.id);
  if (!doc) return res.sendStatus(404);
  res.json(doc); // VULN:CWE-639
});
