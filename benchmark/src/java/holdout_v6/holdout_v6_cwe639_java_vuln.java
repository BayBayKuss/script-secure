@GetMapping("/reports/{id}")
Report show(@PathVariable long id) {
    return reportRepository.findById(id).orElseThrow(); // VULN:CWE-639
}
