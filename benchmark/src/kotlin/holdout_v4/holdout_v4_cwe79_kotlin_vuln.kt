fun profile(call: ApplicationCall, bio: String) {
    call.respondText("<article>$bio</article>", ContentType.Text.Html) // VULN:CWE-79
}
