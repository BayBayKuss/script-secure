app.get('/ping', (req, res) => {
  const host = req.query.host;
  if (!isValidHost(host)) return res.sendStatus(400);
  execFile('ping', ['-c', '1', host], (err, stdout) => res.send(stdout));
});
