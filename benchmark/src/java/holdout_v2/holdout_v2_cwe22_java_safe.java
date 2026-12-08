@GetMapping("/download")
ResponseEntity<Resource> download(@RequestParam String name) {
    Path root = Paths.get("/srv/reports").toAbsolutePath().normalize();
    Path target = root.resolve(name).normalize();
    if (!target.startsWith(root) || !Files.isRegularFile(target)) return ResponseEntity.notFound().build();
    return ResponseEntity.ok(new FileSystemResource(target));
}
