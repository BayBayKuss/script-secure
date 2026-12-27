@GetMapping(value="/comment", produces="text/html")
@ResponseBody String comment(@RequestParam String text) {
    return "<blockquote>" + HtmlUtils.htmlEscape(text) + "</blockquote>";
}
