fun readReport(root: Path, name: String): String {
    val target = root.resolve(name)
    return Files.readString(target) // VULN:CWE-22
}
