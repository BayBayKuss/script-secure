@GetMapping("/reports/{id}")
Report show(@PathVariable long id, Principal principal) {
    return reportRepository.findByIdAndOwnerUsername(id, principal.getName()).orElseThrow();
}
