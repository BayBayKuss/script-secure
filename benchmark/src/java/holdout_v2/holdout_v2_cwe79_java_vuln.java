@GetMapping(value="/welcome", produces="text/html")
@ResponseBody
String welcome(@RequestParam String name) {
    return "<h1>Welcome " + name + "</h1>"; // VULN:CWE-79
}
