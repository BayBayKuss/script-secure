fun export(root: File, name: String): ByteArray {
    val target = File(root, name)
    return target.readBytes() // VULN:CWE-22
}
