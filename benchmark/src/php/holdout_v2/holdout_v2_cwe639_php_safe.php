<?php
$id = $_GET['id'] ?? '';
$record = Document::where('id', $id)->where('owner_id', auth()->id())->firstOrFail();
return response()->json($record);
