app.get('/profile-card', (req, res) => {
  const bio = req.query.bio || '';
  const card = `<article class="profile">${bio}</article>`;
  res.type('html').send(card); // VULN:CWE-79
});
