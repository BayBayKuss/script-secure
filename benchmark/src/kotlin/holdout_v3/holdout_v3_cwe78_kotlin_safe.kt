fun ping(host: String): String {
    require(host.matches(Regex("^[a-zA-Z0-9][a-zA-Z0-9.-]*$")))
    val process = ProcessBuilder("ping", "-c", "1", host).start()
    return process.inputStream.bufferedReader().readText()
}
