fun resolve(host: String): String {
    require(host.matches(Regex("^[a-zA-Z0-9][a-zA-Z0-9.-]*$")))
    val output = ProcessBuilder("nslookup", host).start()
    return output.inputStream.bufferedReader().readText()
}
