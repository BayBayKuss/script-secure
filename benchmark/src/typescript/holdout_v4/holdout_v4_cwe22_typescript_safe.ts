app.get("/files/:name", (req, res) => {
  const root = fs.realpathSync(FILE_ROOT);
  const target = fs.realpathSync(path.resolve(root, req.params.name));
  const relative = path.relative(root, target);
  if (relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative)) return res.sendStatus(400);
  res.download(target);
});
