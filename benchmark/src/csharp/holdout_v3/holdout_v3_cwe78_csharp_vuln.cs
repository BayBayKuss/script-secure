public IActionResult Ping(string host) {
    var process = Process.Start("cmd.exe", "/c ping " + host); // VULN:CWE-78
    return Ok(process);
}
