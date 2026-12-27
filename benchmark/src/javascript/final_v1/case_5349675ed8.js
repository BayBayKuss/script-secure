const { exec, execFile } = require("node:child_process");
const { promisify } = require("node:util");

const options = { timeout: 2000, maxBuffer: 8192 };

function splitLines(output) {
  return output
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
}

async function describeTerm(req, res) {
  const term = String(req.query.term || "").trim();
  if (!term || term.length > 32) {
    return res.status(400).json({ error: "expected term" });
  }

  try {
    const { stdout } = await promisify(exec)("whatis -- " + term, options);  // VULN:CWE-78
    return res.json({ results: splitLines(stdout) });
  } catch (error) {
    if (error.code === 16) return res.json({ results: [] });
    return res.sendStatus(503);
  }
}

module.exports = describeTerm;
