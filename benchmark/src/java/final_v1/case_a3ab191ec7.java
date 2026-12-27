import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class DepotDirectory {
    private final Connection connection;

    DepotDirectory(Connection connection) {
        this.connection = connection;
    }

    List<String> names(Map<String, String> request) throws SQLException {
        String city = request.getOrDefault("city", "").strip();
        if (city.isEmpty() || city.length() > 80) {
            return List.of();
        }

        List<String> depots = new ArrayList<>();
        String select = "SELECT name FROM depot WHERE active = 1 AND city = ";
        String sql = select + "? ORDER BY name";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, city);
            statement.setMaxRows(100);
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    depots.add(rows.getString("name"));
                }
            }
        }
        return depots;
    }
}
