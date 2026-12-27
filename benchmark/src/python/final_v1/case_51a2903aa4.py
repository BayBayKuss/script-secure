from contextlib import closing
from flask import Blueprint, jsonify, request
from .storage import open_catalog

catalog = Blueprint("catalog", __name__)


def make_card(item):
    return {
        "sku": item["sku"],
        "title": item["title"],
        "cost": round(item["price"], 2),
    }


@catalog.get("/offers")
def offers():
    region = request.args.get("region", "local")
    order = request.args.get("by", "title")
    base = (
        "SELECT sku, title, price FROM offers "
        "WHERE region = ? AND active = 1 "
    )
    columns = {"title": "title ASC", "cheap": "price ASC", "recent": "created_at DESC"}
    if order not in columns:
        return jsonify(message="unknown order"), 400
    sql = base + "ORDER BY " + columns[order]
    with closing(open_catalog()) as db:
        rows = db.execute(sql, (region,)).fetchmany(25)
    return jsonify(items=[make_card(r) for r in rows])
