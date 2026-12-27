@GetMapping("/fetch")
String fetch(@RequestParam String host) throws Exception {
    if (!host.startsWith("https://api.example.test/")) throw new IllegalArgumentException();
    Process process = new ProcessBuilder("curl", "--", host).start();
    return new String(process.getInputStream().readAllBytes());
}
