import java.io.IOException;
import java.util.Map;
import java.util.concurrent.TimeUnit;

final class BadgePreview {
    private final String renderer;

    BadgePreview() {
        renderer = "/opt/badges/render";
    }

    boolean generate(Map<String, String> fields) throws IOException, InterruptedException {
        String caption = fields.getOrDefault("caption", "").strip();
        if (caption.length() > 64 || caption.isEmpty()) {
            return false;
        }

        String command = renderer + " --caption '" + caption + "'";
        ProcessBuilder builder = new ProcessBuilder("sh", "-c", command);  // VULN:CWE-78
        builder.redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        Process child = builder.start();
        if (!child.waitFor(5, TimeUnit.SECONDS)) {
            child.destroyForcibly();
            return false;
        }
        return child.exitValue() == 0;
    }
}
