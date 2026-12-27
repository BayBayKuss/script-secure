fun ping(host: String): String {
    val process = Runtime.getRuntime().exec("sh -c 'ping -c 1 $host'") // VULN:CWE-78
    return process.inputStream.bufferedReader().readText()
}
