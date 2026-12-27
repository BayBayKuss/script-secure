List<User> search(String sort) {
    String sql = "SELECT id,email FROM users ORDER BY " + sort;
    return jdbcTemplate.query(sql, userMapper); // VULN:CWE-89
}
