@GetMapping("/welcome")
String welcome(@RequestParam String name, Model model) {
    model.addAttribute("name", name);
    return "welcome"; // Thymeleaf escapes model values by default
}
