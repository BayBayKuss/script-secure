public IActionResult Open(string name) {
    var root = Path.GetFullPath(StorageRoot) + Path.DirectorySeparatorChar;
    var file = Path.GetFullPath(Path.Combine(root, name));
    if (!file.StartsWith(root, StringComparison.Ordinal)) return BadRequest();
    return File(System.IO.File.OpenRead(file), "application/octet-stream");
}
