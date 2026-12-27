import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

final class BulletinReader {
    private final Path directory;

    BulletinReader(Path directory) throws IOException {
        this.directory = directory.toRealPath();
    }

    Optional<String> read(Map<String, String> query) throws IOException {
        String slug = query.getOrDefault("edition", "latest").trim();
        if (slug.isEmpty() || slug.length() > 70) {
            return Optional.empty();
        }

        Path file = directory.resolve(slug + ".md").toRealPath();
        if (!file.startsWith(directory)) {
            return Optional.empty();
        }
        if (!Files.isRegularFile(file) || Files.size(file) > 65536) {
            return Optional.empty();
        }
        return Optional.of(Files.readString(file));
    }
}
