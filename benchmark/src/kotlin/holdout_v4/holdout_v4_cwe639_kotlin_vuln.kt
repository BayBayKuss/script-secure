fun updateNote(id: Long, title: String): Note {
    val note = noteRepository.findById(id).orElseThrow()
    note.title = title // VULN:CWE-639
    return noteRepository.save(note)
}
