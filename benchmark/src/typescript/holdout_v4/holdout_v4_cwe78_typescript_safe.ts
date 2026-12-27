app.get("/lookup", (_req, res) => {
  const host = String(_req.query.host);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9.-]*$/.test(host)) return res.sendStatus(400);
  const output = execFileSync("nslookup", [host], { encoding: "utf8" });
  res.send(output);
});
