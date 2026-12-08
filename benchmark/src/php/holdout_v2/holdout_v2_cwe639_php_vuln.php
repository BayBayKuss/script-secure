<?php
$id = $_GET['id'] ?? '';
$record = Document::findOrFail($id);
return response()->json($record); // VULN:CWE-639
