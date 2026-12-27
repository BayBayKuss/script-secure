app.get("/probe", (req, res) => {
  const host = String(req.query.host);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9.-]*$/.test(host)) return res.sendStatus(400);
  const child = spawn("ping", ["-c", "1", host]);
  child.stdout.pipe(res);
});
