app.post("/notes/:id", async (req, res) => {
  const note = await Note.findOne({ where: { id: req.params.id, ownerId: req.user.id } });
  if (!note) return res.sendStatus(404);
  await note.update(req.body);
  res.json(note);
});
