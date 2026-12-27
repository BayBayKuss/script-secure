@GetMapping("/fetch")
String fetch(@RequestParam String host) throws Exception {
    Process process = new ProcessBuilder("sh", "-c", "curl " + host).start(); // VULN:CWE-78
    return new String(process.getInputStream().readAllBytes());
}
