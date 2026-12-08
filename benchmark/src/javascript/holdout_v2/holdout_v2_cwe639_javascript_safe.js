app.get('/api/documents/:id', requireLogin, async (req, res) => {
  const doc = await Document.findOne({ where: { id: req.params.id, ownerId: req.user.id } });
  if (!doc) return res.sendStatus(404);
  res.json(doc);
});
