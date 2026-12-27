app.get("/probe", (req, res) => {
  const host = String(req.query.host);
  const child = spawn("sh", ["-c", "ping -c 1 " + host]); // VULN:CWE-78
  child.stdout.pipe(res);
});
