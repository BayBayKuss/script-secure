app.get("/users", async (req, res) => {
  const email = String(req.query.email);
  const rows = await db.query("SELECT * FROM users WHERE email = $1", [email]);
  res.json(rows);
});
