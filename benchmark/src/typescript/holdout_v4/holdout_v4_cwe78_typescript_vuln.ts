app.get("/lookup", (_req, res) => {
  const host = String(_req.query.host);
  const output = execSync("nslookup " + host, { encoding: "utf8" }); // VULN:CWE-78
  res.send(output);
});
