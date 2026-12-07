package com.example.reports;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.Principal;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import javax.sql.DataSource;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;

@RestController
@RequestMapping("/api/reports")
public class ReportControllerSafe {

    private static final Path STORAGE = Paths.get("/var/reports").toAbsolutePath().normalize();
    private static final Set<String> SAFE_REDIRECTS = Set.of("/dashboard", "/reports", "/settings");
    private final DataSource dataSource;
    private final ReportRepository repository;
    private final ObjectMapper mapper = new ObjectMapper();

    public ReportControllerSafe(DataSource dataSource, ReportRepository repository) {
        this.dataSource = dataSource;
        this.repository = repository;
    }

    @GetMapping("/search")
    public List<String> search(@RequestParam String title, Principal principal) throws Exception {
        List<String> titles = new ArrayList<>();
        String sql = "SELECT title FROM reports WHERE owner = ? AND title LIKE ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, principal.getName());
            stmt.setString(2, "%" + title + "%");
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    titles.add(rs.getString("title"));
                }
            }
        }
        return titles;
    }

    @GetMapping("/{id}")
    public ReportInfo get(@PathVariable long id, Principal principal) {
        return repository.findByIdAndOwner(id, principal.getName()).orElseThrow(ReportNotFoundException::new);
    }

    @GetMapping("/download")
    public ResponseEntity<Resource> download(@RequestParam String file, Principal principal) {
        Path target = STORAGE.resolve(file).normalize();
        if (!target.startsWith(STORAGE) || !Files.isRegularFile(target)
                || !repository.isOwner(target.getFileName().toString(), principal.getName())) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(new FileSystemResource(target));
    }

    @PostMapping("/import")
    public int importXml(@RequestParam("file") MultipartFile upload) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        Document doc = factory.newDocumentBuilder().parse(upload.getInputStream());
        return doc.getElementsByTagName("report").getLength();
    }

    @PostMapping("/restore")
    public String restore(@RequestBody String snapshotJson, Principal principal) throws Exception {
        SnapshotDto snapshot = mapper.readValue(snapshotJson, SnapshotDto.class);
        repository.restore(principal.getName(), snapshot);
        return "restored";
    }

    @GetMapping("/share")
    public ResponseEntity<Void> share(@RequestParam String next) {
        String target = SAFE_REDIRECTS.contains(next) ? next : "/dashboard";
        return ResponseEntity.status(302).location(URI.create(target)).build();
    }
}
