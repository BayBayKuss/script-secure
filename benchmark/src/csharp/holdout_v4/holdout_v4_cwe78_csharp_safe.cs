public IActionResult Trace(string host) {
    if (!Regex.IsMatch(host, @"^[a-zA-Z0-9][a-zA-Z0-9.-]*$")) return BadRequest();
    var info = new ProcessStartInfo("tracert") { UseShellExecute = false };
    info.ArgumentList.Add(host);
    return Ok(Process.Start(info));
}
