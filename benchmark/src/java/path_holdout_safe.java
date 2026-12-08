@RestController
class ReportController {
    private final Path root = Paths.get("/srv/reports").toAbsolutePath().normalize();
    @GetMapping("/report")
    ResponseEntity<Resource> report(@RequestParam String name) {
        Path path = root.resolve(name).normalize();
        if (!path.startsWith(root) || !Files.isRegularFile(path)) return ResponseEntity.notFound().build();
        return ResponseEntity.ok(new FileSystemResource(path));
    }
}
