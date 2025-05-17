from app import create_app

import utils.transport
import utils.session
app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
