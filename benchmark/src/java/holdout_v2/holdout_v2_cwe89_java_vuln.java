@GetMapping("/users")
List<User> lookup(@RequestParam String email) {
    String sql = "SELECT id,email FROM users WHERE email = '" + email + "'";
    return jdbcTemplate.query(sql, userMapper); // VULN:CWE-89
}
