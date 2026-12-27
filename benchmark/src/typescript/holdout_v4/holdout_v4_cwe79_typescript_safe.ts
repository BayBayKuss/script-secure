app.get("/profile", (req, res) => {
  const bio = String(req.query.bio);
  res.type("html").send(`<article>${escapeHtml(bio)}</article>`);
});
