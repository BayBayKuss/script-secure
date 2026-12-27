fun updateNote(id: Long, ownerId: Long, title: String): Note {
    val note = noteRepository.findByIdAndOwnerId(id, ownerId) ?: throw NotFoundException()
    note.title = title
    return noteRepository.save(note)
}
