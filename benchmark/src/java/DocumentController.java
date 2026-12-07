package com.example.docs;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.ObjectInputStream;
import java.net.URI;
import java.security.Principal;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.w3c.dom.Document;

@RestController
@RequestMapping("/api/documents")
public class DocumentController {

    private static final String STORAGE = "/var/docs/";
    private final DataSource dataSource;
    private final DocumentRepository repository;

    public DocumentController(DataSource dataSource, DocumentRepository repository) {
        this.dataSource = dataSource;
        this.repository = repository;
    }

    @GetMapping("/search")
    public List<String> search(@RequestParam String title) throws Exception {
        List<String> titles = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT title FROM documents WHERE title LIKE '%" + title + "%'")) { // VULN:CWE-89
            while (rs.next()) {
                titles.add(rs.getString("title"));
            }
        }
        return titles;
    }

    @GetMapping("/{id}")
    public DocumentInfo get(@PathVariable long id, Principal principal) {
        return repository.findById(id).orElseThrow(DocumentNotFoundException::new); // VULN:CWE-639
    }

    @GetMapping("/download")
    public ResponseEntity<Resource> download(@RequestParam String file) {
        return ResponseEntity.ok(new FileSystemResource(new File(STORAGE + file))); // VULN:CWE-22
    }

    @PostMapping("/import")
    public int importXml(@RequestParam("file") MultipartFile upload) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); // VULN:CWE-611
        DocumentBuilder builder = factory.newDocumentBuilder();
        Document doc = builder.parse(upload.getInputStream());
        return doc.getElementsByTagName("document").getLength();
    }

    @PostMapping("/restore")
    public String restore(@RequestBody byte[] snapshot) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(snapshot))) {
            Object state = in.readObject(); // VULN:CWE-502
            repository.restore((Snapshot) state);
        }
        return "restored";
    }

    @GetMapping("/share")
    public ResponseEntity<Void> share(@RequestParam String next) {
        return ResponseEntity.status(302).location(URI.create(next)).build(); // VULN:CWE-601
    }
}
