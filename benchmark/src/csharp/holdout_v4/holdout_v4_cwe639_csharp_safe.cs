public IActionResult Delete(int id) {
    var row = db.Documents.SingleOrDefault(d => d.Id == id && d.OwnerId == UserId);
    if (row is null) return NotFound();
    db.Documents.Remove(row); db.SaveChanges(); return Ok();
}
