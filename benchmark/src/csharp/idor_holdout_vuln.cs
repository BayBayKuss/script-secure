[HttpGet("documents/{id:int}")]
public async Task<IActionResult> GetDocument(int id)
{
    var document = await _db.Documents.FindAsync(id);
    if (document == null) return NotFound();
    return Ok(document); // VULN:CWE-639
}
