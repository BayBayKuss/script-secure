app.get('/api/documents/:id', requireLogin, async (req, res) => {
  const document = await Document.findOne({
    where: { id: req.params.id, ownerId: req.user.id }
  });
  if (!document) return res.sendStatus(404);
  res.json({ id: document.id, text: document.text });
});
