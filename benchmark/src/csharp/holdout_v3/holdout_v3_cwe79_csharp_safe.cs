public IActionResult Welcome(string name) {
    var safeName = HtmlEncoder.Default.Encode(name);
    return Content($"<h1>Welcome {safeName}</h1>", "text/html");
}
