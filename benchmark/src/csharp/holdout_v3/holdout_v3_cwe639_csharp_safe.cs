public IActionResult Show(int id) {
    var document = db.Documents.SingleOrDefault(d => d.Id == id && d.OwnerId == UserId);
    return Ok(document);
}
