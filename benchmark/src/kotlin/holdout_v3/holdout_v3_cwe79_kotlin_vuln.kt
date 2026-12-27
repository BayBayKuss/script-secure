fun welcome(call: ApplicationCall, name: String) {
    call.respondText("<h1>Welcome $name</h1>", ContentType.Text.Html) // VULN:CWE-79
}
