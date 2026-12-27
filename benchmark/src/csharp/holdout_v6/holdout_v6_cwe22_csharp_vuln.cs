public IActionResult Open(string name) {
    var file = new FileInfo(Path.GetFullPath(Path.Combine(StorageRoot, name)));
    return File(file.OpenRead(), "application/octet-stream"); // VULN:CWE-22
}
