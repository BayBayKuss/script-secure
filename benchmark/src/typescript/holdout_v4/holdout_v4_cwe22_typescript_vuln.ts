app.get("/files/:name", (req, res) => {
  const target = path.resolve(FILE_ROOT, req.params.name);
  res.download(target); // VULN:CWE-22
});
