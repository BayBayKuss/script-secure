@GetMapping("/ping")
String ping(@RequestParam String host) throws Exception {
    if (!host.matches("[A-Za-z0-9.:-]{1,253}")) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
    Process p = new ProcessBuilder("ping", "-c", "1", host).start();
    return new String(p.getInputStream().readAllBytes());
}
