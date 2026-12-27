public IActionResult Profile(string bio) {
    return Content($"<section>{HtmlEncoder.Default.Encode(bio)}</section>", "text/html");
}
