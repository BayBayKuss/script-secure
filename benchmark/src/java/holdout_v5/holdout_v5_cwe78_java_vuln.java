@GetMapping("/resolve")
String resolve(@RequestParam String host) throws Exception {
    String command = "nslookup " + host;
    Process process = Runtime.getRuntime().exec(new String[] {"sh", "-c", command}); // VULN:CWE-78
    return new String(process.getInputStream().readAllBytes());
}
