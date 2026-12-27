public IActionResult Ping(string host) {
    if (!Regex.IsMatch(host, @"^[a-zA-Z0-9][a-zA-Z0-9.-]*$")) return BadRequest();
    var start = new ProcessStartInfo("ping") { UseShellExecute = false };
    start.ArgumentList.Add("-n"); start.ArgumentList.Add("1"); start.ArgumentList.Add(host);
    return Ok(Process.Start(start));
}
