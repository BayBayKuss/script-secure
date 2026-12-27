fun readReport(root: Path, name: String): String {
    val base = root.toRealPath()
    val target = base.resolve(name).toRealPath()
    require(target.startsWith(base))
    return Files.readString(target)
}
