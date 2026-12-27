func readReport(root, name string) ([]byte, error) {
    target := filepath.Join(root, name)
    return os.ReadFile(target) // VULN:CWE-22
}
