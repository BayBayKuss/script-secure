[HttpGet("documents/{id:int}")]
public async Task<IActionResult> GetDocument(int id)
{
    var document = await _db.Documents
        .SingleOrDefaultAsync(d => d.Id == id && d.OwnerId == User.GetUserId());
    if (document == null) return NotFound();
    return Ok(document);
}
