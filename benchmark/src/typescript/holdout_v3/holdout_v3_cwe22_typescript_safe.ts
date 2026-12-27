app.get("/download", async (req, res) => {
  const root = await fs.realpath(ROOT);
  const file = await fs.realpath(path.resolve(root, String(req.query.name)));
  const relative = path.relative(root, file);
  if (relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative)) return res.sendStatus(400);
  res.send(await fs.readFile(file));
});
