
import os
import threading

import server
from app import app


def start_atm_server():
    server.start_server()


thread = threading.Thread(
    target=start_atm_server,
    daemon=True
)
thread.start()

# Start Flask on Render's assigned port.
port = int(os.environ.get("PORT", 10000))

app.run(
    host="0.0.0.0",
    port=port,
    debug=False,
    threaded=False
)
