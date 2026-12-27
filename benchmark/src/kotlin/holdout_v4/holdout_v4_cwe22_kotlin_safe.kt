fun export(root: File, name: String): ByteArray {
    val base = root.canonicalFile
    val target = File(base, name).canonicalFile
    require(target.toPath().startsWith(base.toPath()))
    return target.readBytes()
}
