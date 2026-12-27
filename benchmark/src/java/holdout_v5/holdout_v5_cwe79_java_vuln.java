@GetMapping(value="/greeting", produces="text/html")
void greeting(@RequestParam String name, HttpServletResponse response) throws IOException {
    response.getWriter().write("<h2>Hello " + name + "</h2>"); // VULN:CWE-79
}
