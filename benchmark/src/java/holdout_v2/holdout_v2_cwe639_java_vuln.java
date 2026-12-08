@GetMapping("/api/documents/{id}")
Document document(@PathVariable long id) {
    return repository.findById(id).orElseThrow(); // VULN:CWE-639
}
