app.get("/download", async (req, res) => {
  const file = path.join(ROOT, String(req.query.name));
  res.send(await fs.readFile(file)); // VULN:CWE-22
});
