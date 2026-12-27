app.get("/asset", async (req, res) => {
  const root = await fs.promises.realpath(ASSET_ROOT);
  const target = await fs.promises.realpath(path.resolve(root, String(req.query.name)));
  const relative = path.relative(root, target);
  if (relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative)) return res.sendStatus(400);
  res.send(await fs.promises.readFile(target));
});
