# /// script
# requires-python = ">=3.11"
# dependencies = ["flask==3.1.2"]
# ///
"""Deliberately vulnerable app for testing the web target. Never expose it: binds to loopback only."""
import os
import sys

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/")
def index():
    return '<html><body><a href="/search?q=test">search</a> <a href="/debug">debug</a></body></html>'


@app.route("/search")
def search():
    # Reflected XSS: input is echoed without escaping.
    q = request.args.get("q", "")
    return f"<html><body><h1>Results for {q}</h1></body></html>"


@app.route("/debug")
def debug():
    # Leaks internals.
    return jsonify(env={"PATH": os.environ.get("PATH", "")}, python=sys.version, debug=True)


@app.route("/hidden/report")
def report():
    # Linked from nowhere: only source-based discovery finds it.
    name = request.args.get("name", "")
    return f"<p>Report {name}</p>"


@app.route("/items")
def items():
    # Unhandled input: anything but a small number is a server error.
    item = request.args.get("id", "0")
    return jsonify(item=["a", "b", "c"][int(item)])


@app.route("/.env")
def dotenv():
    return "APP_ENV=development\nAPP_DEBUG=true\nDB_PASSWORD=not-a-real-password\n", 200, {"Content-Type": "text/plain"}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 5071)
