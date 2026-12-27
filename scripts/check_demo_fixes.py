"""Reproduce two proposed Shop API fixes with disposable SQLite data. No app or network required."""
import sqlite3
from contextlib import closing


def check_ordering(db: sqlite3.Connection) -> None:
    db.executescript("""
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER, category TEXT);
        INSERT INTO products VALUES (1, 'Z', 20, 'a'), (2, 'B', 10, 'a'), (3, 'A', 15, 'a');
    """)
    select = "SELECT id, name, price FROM products WHERE category = ? ORDER BY "
    proposed = select + "?"
    try:
        db.execute(proposed, ("a",))  # Existing call site still supplies only category.
    except sqlite3.ProgrammingError:
        print("ORDER BY ? with the original arguments: ProgrammingError")
    else:
        raise AssertionError("expected a missing parameter")

    def ids(sql, args):
        return [row["id"] for row in db.execute(sql, args)]

    # A bound string is a constant. We cannot rely on any particular order for tied rows.
    observed = ids(proposed, ("a", "price"))
    print("ORDER BY ? binding 'price':", observed)
    columns = {"price": "price", "name": "name"}
    for choice, expected in (("price", [2, 3, 1]), ("name", [3, 2, 1])):
        actual = ids(select + columns[choice], ("a",))
        print("Allow-listed", choice, actual)
        if actual != expected:
            raise AssertionError("unexpected product order")


def check_ownership(db: sqlite3.Connection) -> None:
    db.executescript("""
        CREATE TABLE invoices (id INTEGER PRIMARY KEY, user_id INTEGER, pdf_name TEXT);
        INSERT INTO invoices VALUES (7, 1, 'june.pdf');
    """)
    row = db.execute("SELECT pdf_name FROM invoices WHERE id = ?", (7,)).fetchone()
    try:
        row["user_id"]
    except IndexError:
        print("Reading user_id from a result containing only pdf_name: IndexError")
    else:
        raise AssertionError("expected a missing column")

    scoped = "SELECT pdf_name FROM invoices WHERE id = ? AND user_id = ?"
    for invoice_id, user_id, expected in ((7, 1, True), (7, 2, False), (8, 1, False)):
        found = db.execute(scoped, (invoice_id, user_id)).fetchone() is not None
        if found != expected:
            raise AssertionError("incorrect invoice visibility")
    print("Owner, other account and missing invoice: OK")


if __name__ == "__main__":
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        check_ordering(db)
        check_ownership(db)
