[HttpGet("download")]
public IActionResult Download(string fileName)
{
    var root = Path.GetFullPath(_root);
    var path = Path.GetFullPath(Path.Combine(root, Path.GetFileName(fileName)));
    if (!path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return NotFound();
    return PhysicalFile(path, "application/octet-stream");
}
