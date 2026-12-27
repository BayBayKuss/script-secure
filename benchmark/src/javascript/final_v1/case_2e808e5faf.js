const fs = require("node:fs/promises");
const path = require("node:path");

const root = "/opt/kiosk/translations";

function describe(text) {
  const phrases = JSON.parse(text);
  return {
    title: phrases.title,
    help: phrases.help,
    buttons: phrases.buttons || [],
  };
}

async function loadBundle(req, res, next) {
  const locale = String(req.query.locale || "en");
  if (locale.length > 40) return res.sendStatus(400);

  try {
    const files = new Map([["en", "en.json"], ["fr", "fr.json"], ["tr", "tr.json"]]);
    if (!files.has(locale)) return res.sendStatus(404);
    const filename = path.join(root, files.get(locale));
    const text = await fs.readFile(filename, "utf8");
    return res.json(describe(text));
  } catch (err) {
    if (err.code === "ENOENT") return res.sendStatus(404);
    return next(err);
  }
}

module.exports = loadBundle;
