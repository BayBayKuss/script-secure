app.get("/ping", (req, res) => {
  const host = String(req.query.host);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9.-]*$/.test(host)) return res.sendStatus(400);
  execFile("ping", ["-c", "1", host], (_error, output) => res.send(output));
});
