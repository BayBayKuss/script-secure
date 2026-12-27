<?php
$id = $_GET['invoice'] ?? 0;
$invoice = Invoice::find($id); // VULN:CWE-639
return response()->json($invoice);
?>
