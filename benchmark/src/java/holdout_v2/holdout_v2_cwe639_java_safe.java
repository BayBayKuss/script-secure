@GetMapping("/api/documents/{id}")
Document document(@PathVariable long id, Principal principal) {
    return repository.findByIdAndOwnerId(id, principal.getName()).orElseThrow();
}
