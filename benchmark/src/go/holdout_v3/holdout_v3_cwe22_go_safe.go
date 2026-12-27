func readReport(root, name string) ([]byte, error) {
	base, err := filepath.EvalSymlinks(root)
	if err != nil { return nil, err }
	target, err := filepath.EvalSymlinks(filepath.Join(base, name))
	if err != nil { return nil, err }
	rel, err := filepath.Rel(base, target)
    if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) { return nil, os.ErrPermission }
    return os.ReadFile(target)
}
