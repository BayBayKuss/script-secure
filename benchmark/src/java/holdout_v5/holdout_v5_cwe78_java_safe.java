@GetMapping("/resolve")
String resolve(@RequestParam String host) throws Exception {
    if (!host.matches("[a-zA-Z0-9.-]+")) throw new IllegalArgumentException();
    Process process = new ProcessBuilder("nslookup", host).start();
    return new String(process.getInputStream().readAllBytes());
}
