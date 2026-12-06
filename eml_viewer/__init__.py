import os

from flask import Flask


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        # A folder is opened as one request: allow a larger body and many file parts.
        MAX_CONTENT_LENGTH=200 * 1024 * 1024,
        MAX_FORM_PARTS=10_000,
        UPLOAD_DIR=os.path.join(app.instance_path, "uploads"),
    )
    if test_config:
        app.config.update(test_config)

    for folder in ("batches", "pst-properties"):
        os.makedirs(os.path.join(app.config["UPLOAD_DIR"], folder), exist_ok=True)

    from eml_viewer.routes import bp

    app.register_blueprint(bp)
    return app
