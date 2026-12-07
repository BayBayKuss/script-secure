# Runs the benchmark for several models and modes, then prints the comparison table.
# Usage (from the project root):  powershell -ExecutionPolicy Bypass -File scripts\run_benchmarks.ps1
param(
    [string[]]$Models = @("gemma4:12b-it-qat", "qwen3.5:9b", "qwen2.5-coder:7b"),
    [switch]$WithAblation    # also run "RAG without hints"
)

$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
foreach ($model in $Models) {
    & $py -m vulnscan bench --model $model
    & $py -m vulnscan bench --model $model --no-rag --no-hints
    if ($WithAblation) {
        & $py -m vulnscan bench --model $model --no-hints
    }
}
& $py -m vulnscan compare
