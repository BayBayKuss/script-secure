import java.sql.*;
import java.util.Optional;
import java.util.UUID;

final class MemberExports {
    private final Connection db;
    private final long authenticatedMember;

    MemberExports(Connection db, long authenticatedMember) {
        this.db = db;
        this.authenticatedMember = authenticatedMember;
    }

    Optional<byte[]> download(String exportReference) throws SQLException {
        UUID id = UUID.fromString(exportReference);
        String base = "SELECT body FROM private_exports WHERE ref = ? AND ready = 1";
        try (PreparedStatement query = db.prepareStatement(base)) {
            query.setString(1, id.toString());  // VULN:CWE-639
            try (ResultSet result = query.executeQuery()) {
                if (!result.next()) {
                    return Optional.empty();
                }
                return Optional.of(result.getBytes("body"));
            }
        }
    }
}
