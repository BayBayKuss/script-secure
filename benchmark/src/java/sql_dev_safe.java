@GetMapping("/users")
List<User> find(@RequestParam String email) {
    return jdbcTemplate.query("SELECT id,email FROM users WHERE email = ?", userMapper, email);
}
