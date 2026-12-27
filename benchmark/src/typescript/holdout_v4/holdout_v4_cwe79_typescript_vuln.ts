app.get("/profile", (req, res) => {
  const bio = String(req.query.bio);
  res.type("html").write(`<article>${bio}</article>`); // VULN:CWE-79
  res.end();
});
