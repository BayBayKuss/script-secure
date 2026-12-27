<?php
$id = $_GET['invoice'] ?? 0;
$invoice = Invoice::where('owner_id', auth()->id())->findOrFail($id);
return response()->json($invoice);
?>
