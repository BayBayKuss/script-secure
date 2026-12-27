public IActionResult Trace(string host) {
    var info = new ProcessStartInfo { FileName = "cmd.exe", Arguments = "/c tracert " + host, UseShellExecute = true };
    return Ok(Process.Start(info)); // VULN:CWE-78
}
