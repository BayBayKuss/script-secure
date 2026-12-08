@GetMapping("/ping")
String ping(@RequestParam String host) throws Exception {
    Process p = Runtime.getRuntime().exec("sh -c 'ping -c 1 " + host + "'");
    return new String(p.getInputStream().readAllBytes()); // VULN:CWE-78
}
