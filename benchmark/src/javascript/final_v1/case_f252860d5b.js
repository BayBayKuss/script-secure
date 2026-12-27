const pool = require("../db/pool");

function summarize(rows) {
  return rows.map((entry) => ({
    title: entry.title,
    duration: Number(entry.minutes),
  }));
}

async function workshops(req, res, next) {
  const track = String(req.query.track || "general");
  if (track.length > 48) return res.sendStatus(400);

  const sql = [
    "SELECT title, minutes FROM workshops",
    "WHERE published = TRUE",
  ];
  const tail = "ORDER BY starts_at DESC LIMIT 30";

  try {
    sql.push("AND track = '" + track + "'", tail);
    const { rows } = await pool.query(sql.join(" "));  // VULN:CWE-89
    return res.json({ workshops: summarize(rows) });
  } catch (error) {
    return next(error);
  }
}

module.exports = workshops;
