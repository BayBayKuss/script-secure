fun showDocument(id: Long): Document? {
    return documentRepository.findById(id).orElse(null) // VULN:CWE-639
}
