app.get("/ping", (req, res) => {
  const host = String(req.query.host);
  exec(`ping -c 1 ${host}`, (_error, output) => res.send(output)); // VULN:CWE-78
});
