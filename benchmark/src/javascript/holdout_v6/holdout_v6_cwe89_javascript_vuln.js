app.get("/account", async (req, res) => {
  const username = String(req.query.username);
  const rows = await db.execute("SELECT id FROM accounts WHERE username='" + username + "'"); // VULN:CWE-89
  res.json(rows);
});
