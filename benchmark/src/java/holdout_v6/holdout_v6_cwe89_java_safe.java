List<User> search(String sort) {
    Set<String> columns = Set.of("name", "created_at");
    String column = columns.contains(sort) ? sort : "name";
    return jdbcTemplate.query("SELECT id,email FROM users ORDER BY " + column, userMapper);
}
