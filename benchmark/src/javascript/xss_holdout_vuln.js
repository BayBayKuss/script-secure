app.get('/welcome', (req, res) => {
  const name = req.query.name || 'guest';
  res.send(`<h1>Welcome ${name}</h1>`); // VULN:CWE-79
});
