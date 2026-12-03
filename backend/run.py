"""NetSentinel Backend Entrypoint."""

from app import create_app, socketio

app = create_app()

if __name__ == "__main__":
    socketio.run(
        app,
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=False,
        allow_unsafe_werkzeug=True,
    )
