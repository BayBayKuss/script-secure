app.get("/account", async (req, res) => {
  const email = String(req.query.email);
  const result = await pool.query("SELECT id FROM accounts WHERE email = $1", [email]);
  res.json(result.rows);
});
