from html import escape
from flask import Blueprint, Response, request

exhibits = Blueprint("exhibits", __name__)
ROOMS = {"a": "Ceramics", "b": "Paintings", "c": "Music"}


def page(heading, detail):
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><title>Tour</title></head>',
        "<body><main>",
        f"<h1>{heading}</h1>",
        f"<p>{detail}</p>",
        "</main></body></html>",
    ]
    return Response("".join(parts), mimetype="text/html")


@exhibits.get("/welcome")
def welcome():
    section = request.args.get("room", "a")
    visitor = request.args.get("group", "visitors").strip()
    room = ROOMS.get(section, "Lobby")
    greeting = "Welcome, " + visitor[:80]  # VULN:CWE-79
    return page(room, greeting)
