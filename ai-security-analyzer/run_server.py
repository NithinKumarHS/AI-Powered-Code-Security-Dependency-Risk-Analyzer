#!/usr/bin/env python3
"""
Flask API Server - Separate from CLI
Run this file to start the API server
"""

import os
import sys

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(__file__))

from src.api.app import create_app

if __name__ == '__main__':
    app = create_app()
    
    port = int(os.getenv('PORT', 5000))
    debug = os.getenv('FLASK_ENV', 'development') == 'development'
    
    print(f"""
    ╔═══════════════════════════════════════════════════════╗
    ║   AI Security Analyzer API Server                    ║
    ║   Running on: http://localhost:{port}                   ║
    ║   Health Check: http://localhost:{port}/health          ║
    ║   API Base: http://localhost:{port}/api                 ║
    ╚═══════════════════════════════════════════════════════╝
    """)
    
    app.run(
        host='0.0.0.0',
        port=port,
        debug=debug,
        use_reloader=debug
    )
