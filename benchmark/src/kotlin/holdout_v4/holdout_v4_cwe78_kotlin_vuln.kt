fun resolve(host: String): String {
    val output = ProcessBuilder("bash", "-c", "nslookup $host").start() // VULN:CWE-78
    return output.inputStream.bufferedReader().readText()
}
