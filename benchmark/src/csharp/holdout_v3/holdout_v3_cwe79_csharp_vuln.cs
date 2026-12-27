public IActionResult Welcome(string name) {
    return Content($"<h1>Welcome {name}</h1>", "text/html"); // VULN:CWE-79
}
