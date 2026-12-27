fun profile(call: ApplicationCall, bio: String) {
    call.respondText("<article>${HtmlUtils.htmlEscape(bio)}</article>", ContentType.Text.Html)
}
