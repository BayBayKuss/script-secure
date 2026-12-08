app.get('/users', async (req, res) => {
  const email = req.query.email;
  const rows = await db.query(`SELECT id,email FROM users WHERE email = '${email}'`); // VULN:CWE-89
  res.json(rows);
});
