app.get('/download', (req, res) => {
  const file = path.join('/srv/reports', req.params.name);
  res.sendFile(file); // VULN:CWE-22
});
