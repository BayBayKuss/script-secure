fun welcome(call: ApplicationCall, name: String) {
    call.respondText("<h1>Welcome ${escapeHtml(name)}</h1>", ContentType.Text.Html)
}
