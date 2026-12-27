@GetMapping(value="/greeting", produces="text/html")
void greeting(@RequestParam String name, HttpServletResponse response) throws IOException {
    response.getWriter().write("<h2>Hello " + HtmlUtils.htmlEscape(name) + "</h2>");
}
