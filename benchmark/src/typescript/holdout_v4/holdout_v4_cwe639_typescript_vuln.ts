app.post("/notes/:id", async (req, res) => {
  const note = await Note.findByPk(req.params.id);
  await note.update(req.body); // VULN:CWE-639
  res.json(note);
});
