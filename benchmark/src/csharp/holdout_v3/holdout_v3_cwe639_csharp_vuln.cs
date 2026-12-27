public IActionResult Show(int id) {
    var document = db.Documents.Find(id); // VULN:CWE-639
    return Ok(document);
}
