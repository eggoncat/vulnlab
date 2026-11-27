from werkzeug.serving import WSGIRequestHandler


def handler_for(app):
    """Request handler whose Server header follows the VULN_HEADERS flag."""

    class LabRequestHandler(WSGIRequestHandler):
        def version_string(self):
            if app.config["VULN_HEADERS"]:
                return super().version_string()  # VULNERABLE: "Werkzeug/x.y Python/3.x"
            return "FakeBank"                    # FIXED: no version information

    return LabRequestHandler