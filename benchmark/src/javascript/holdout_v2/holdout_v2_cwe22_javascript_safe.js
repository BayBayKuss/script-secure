app.get('/download', (req, res) => {
  const root = path.resolve('/srv/reports');
  const file = path.resolve(root, path.basename(req.params.name));
  if (!file.startsWith(root + path.sep)) return res.sendStatus(404);
  res.sendFile(file);
});
