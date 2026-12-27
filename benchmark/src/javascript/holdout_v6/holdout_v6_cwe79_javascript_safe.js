app.get("/comment", (req, res) => {
  const comment = String(req.query.comment);
  res.type("html").send("<blockquote>" + escapeHtml(comment) + "</blockquote>");
});
