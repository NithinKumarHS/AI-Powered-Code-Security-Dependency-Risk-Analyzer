"""
Stream handler for real-time progress updates
Uses Server-Sent Events (SSE) to stream scan progress to frontend
"""

import time
import json
from queue import Queue
from threading import Thread

class ProgressStreamer:
    """Manages progress streaming for scans"""
    
    def __init__(self):
        self.streams = {}  # {scan_id: Queue}
    
    def create_stream(self, scan_id):
        """Create a new progress stream for a scan"""
        self.streams[scan_id] = Queue()
        return self.streams[scan_id]
    
    def send_progress(self, scan_id, message, progress=None, status='info'):
        """Send progress update to stream"""
        if scan_id in self.streams:
            data = {
                'message': message,
                'progress': progress,
                'status': status,
                'timestamp': time.time()
            }
            self.streams[scan_id].put(data)
    
    def close_stream(self, scan_id):
        """Close and cleanup stream"""
        if scan_id in self.streams:
            self.streams[scan_id].put(None)  # Signal completion
            del self.streams[scan_id]
    
    def get_stream(self, scan_id):
        """Get stream for a scan"""
        return self.streams.get(scan_id)

# Global progress streamer
progress_streamer = ProgressStreamer()
