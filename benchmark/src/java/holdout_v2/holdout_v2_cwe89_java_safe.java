@GetMapping("/users")
List<User> lookup(@RequestParam String email) {
    return jdbcTemplate.query("SELECT id,email FROM users WHERE email = ?", userMapper, email);
}
