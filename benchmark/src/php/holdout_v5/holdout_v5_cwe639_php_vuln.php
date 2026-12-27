<?php
$id = $_GET['invoice'] ?? 0;
$invoice = Invoice::findOrFail($id); // VULN:CWE-639
return response()->json($invoice);
?>
