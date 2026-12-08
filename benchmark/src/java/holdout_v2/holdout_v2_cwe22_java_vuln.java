@GetMapping("/download")
ResponseEntity<Resource> download(@RequestParam String name) {
    Path target = Paths.get("/srv/reports/" + name);
    return ResponseEntity.ok(new FileSystemResource(target)); // VULN:CWE-22
}
