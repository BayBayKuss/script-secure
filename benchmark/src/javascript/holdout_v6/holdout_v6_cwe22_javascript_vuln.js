app.get("/asset", async (req, res) => {
  const name = String(req.query.name);
  const target = path.resolve(ASSET_ROOT, name);
  res.send(await fs.promises.readFile(target)); // VULN:CWE-22
});
