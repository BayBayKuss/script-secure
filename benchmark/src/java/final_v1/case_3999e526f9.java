import java.io.IOException;
import java.io.Writer;
import java.util.Map;

final class WaitlistView {
    private final Writer out;

    WaitlistView(Writer out) {
        this.out = out;
    }

    void render(Map<String, String> parameters, int remaining) throws IOException {
        String course = parameters.getOrDefault("topic", "Workshop");
        if (course.isBlank()) {
            course = "Workshop";
        }
        out.write("<!doctype html><html><body><section>");
        out.write("<h2>Join the waitlist</h2>");
        String text = course.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;");
        out.write("<p>Course: " + text + "</p>");
        if (remaining > 0) {
            out.write("<p>Places left: " + remaining + "</p>");
        }
        out.write("</section></body></html>");
        out.flush();
    }
}
