@RestController
class ReportController {
    @GetMapping("/report")
    ResponseEntity<Resource> report(@RequestParam String name) {
        Path path = Paths.get("/srv/reports/" + name);
        return ResponseEntity.ok(new FileSystemResource(path)); // VULN:CWE-22
    }
}
