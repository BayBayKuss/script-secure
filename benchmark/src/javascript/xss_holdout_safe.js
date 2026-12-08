app.get('/welcome', (req, res) => {
  const name = req.query.name || 'guest';
  res.render('welcome', { name }); // template auto-escapes HTML
});
