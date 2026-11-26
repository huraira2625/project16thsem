# wsgi.py
from run import app

# Vercel needs the app instance exposed as 'application' or 'app'
application = app