from flask import Blueprint, jsonify, request

api = Blueprint("api", __name__)


@api.get("/search")
def search():
    q = request.args.get("q", "")
    return jsonify({"query": q, "results": []})


@api.post("/login")
def login():
    body = request.get_json(silent=True) or {}
    if body.get("password") == "correct horse":
        return jsonify({"ok": True})
    return jsonify({"ok": False}), 401
