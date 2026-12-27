@GetMapping("/attachment")
Resource attachment(@RequestParam String name) throws IOException {
    File file = new File(UPLOAD_ROOT, name).getCanonicalFile();
    return new FileSystemResource(file); // VULN:CWE-22
}
