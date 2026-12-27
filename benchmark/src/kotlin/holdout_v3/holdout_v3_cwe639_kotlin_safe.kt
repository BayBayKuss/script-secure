fun showDocument(id: Long, ownerId: Long): Document? {
    return documentRepository.findByIdAndOwnerId(id, ownerId)
}
