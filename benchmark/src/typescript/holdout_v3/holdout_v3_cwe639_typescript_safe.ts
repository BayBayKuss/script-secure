app.get("/documents/:id", async (req, res) => {
  const document = await Document.findOne({ where: { id: req.params.id, ownerId: req.user.id } });
  res.json(document);
});
