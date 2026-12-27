public IActionResult Delete(int id) {
    var row = db.Documents.Single(d => d.Id == id);
    db.Documents.Remove(row); // VULN:CWE-639
    db.SaveChanges(); return Ok();
}
