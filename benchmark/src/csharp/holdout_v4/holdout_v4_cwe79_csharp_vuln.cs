public IActionResult Profile(string bio) {
    return Content($"<section>{bio}</section>", "text/html"); // VULN:CWE-79
}
