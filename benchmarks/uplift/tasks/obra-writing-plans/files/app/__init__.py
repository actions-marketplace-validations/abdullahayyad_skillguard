from flask import Flask

from .routes import api


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(config or {})
    app.register_blueprint(api, url_prefix="/api")
    return app
