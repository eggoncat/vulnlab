from app import create_app
from app.serving import handler_for

app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, request_handler=handler_for(app))