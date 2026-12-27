app.get("/welcome", (req, res) => {
  const name = String(req.query.name);
  res.type("html").send(`<h1>Welcome ${name}</h1>`); // VULN:CWE-79
});
