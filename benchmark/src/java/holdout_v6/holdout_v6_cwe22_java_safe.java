@GetMapping("/attachment")
Resource attachment(@RequestParam String name) throws IOException {
    File root = new File(UPLOAD_ROOT).getCanonicalFile();
    File file = new File(root, name).getCanonicalFile();
    if (!file.toPath().startsWith(root.toPath())) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
    return new FileSystemResource(file);
}
