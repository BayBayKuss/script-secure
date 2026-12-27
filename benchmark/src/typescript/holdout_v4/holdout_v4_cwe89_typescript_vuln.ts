app.get("/account", async (req, res) => {
  const email = String(req.query.email);
  const result = await pool.query("SELECT id FROM accounts WHERE email = '" + email + "'"); // VULN:CWE-89
  res.json(result.rows);
});
