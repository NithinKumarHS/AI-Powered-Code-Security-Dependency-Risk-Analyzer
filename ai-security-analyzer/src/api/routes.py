"""
API Routes for Flask Security Analyzer
Handles all scan endpoints with real-time progress streaming and AI summary caching
"""

from flask import Blueprint, request, jsonify, send_file, Response, stream_with_context
from werkzeug.utils import secure_filename
import os
import json
import tempfile
import shutil
from datetime import datetime
from pathlib import Path
from threading import Thread
from .utils import (
    run_dependency_scan,
    run_code_scan,
    run_full_scan,
    parse_scan_results,
    allowed_file,
    generate_export_file
)
from .stream_handler import progress_streamer

api_bp = Blueprint('api', __name__)

# In-memory storage
scan_history = []
scan_counter = 0
scan_results_cache = {}  # Cache for async scan results
ai_summaries_cache = {}  # Cache for AI summaries


def format_sse_message(data):
    """Format data as Server-Sent Event"""
    return f"data: {json.dumps(data)}\n\n"


def extract_uploaded_files(files_list):
    """
    Extract multiple uploaded files to a temporary directory
    Preserves original filenames
    """
    temp_dir = tempfile.mkdtemp()
    saved_files = []
    
    for file in files_list:
        if file and file.filename:
            # Keep original filename (important for requirements.txt, etc.)
            filename = file.filename
            # Remove any directory path for security
            filename = os.path.basename(filename)
            
            filepath = os.path.join(temp_dir, filename)
            
            # Create subdirectories if needed
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            
            file.save(filepath)
            saved_files.append(filepath)
            print(f"Saved file: {filepath}")
    
    print(f"Extracted {len(saved_files)} file(s) to {temp_dir}")
    print(f"Files: {saved_files}")
    
    return temp_dir, saved_files


def run_scan_with_progress(scan_type, scan_path, scan_id, scan_code_flag=True):
    """Run scan in background thread with progress updates"""
    try:
        if scan_type == 'dependency':
            progress_streamer.send_progress(scan_id, "🔍 Starting dependency security scan...", 10)
            result = run_dependency_scan(scan_path, scan_id)
        elif scan_type == 'code':
            progress_streamer.send_progress(scan_id, "🔍 Starting static code security scan...", 10)
            result = run_code_scan(scan_path, scan_id)
        elif scan_type == 'full':
            progress_streamer.send_progress(scan_id, "🔍 Starting comprehensive security scan...", 10)
            result = run_full_scan(scan_path, scan_code_flag, scan_id)
        
        formatted_result = parse_scan_results(result)
        
        # Cache result
        scan_results_cache[scan_id] = formatted_result
        
        progress_streamer.send_progress(scan_id, "✓ Scan completed successfully!", 100, 'success')
        progress_streamer.close_stream(scan_id)
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        progress_streamer.send_progress(scan_id, f"✗ Error: {str(e)}", 100, 'error')
        progress_streamer.close_stream(scan_id)
        scan_results_cache[scan_id] = {'error': str(e)}


@api_bp.route('/scan/stream/<int:scan_id>', methods=['GET'])
def stream_scan_progress(scan_id):
    """Stream scan progress in real-time using Server-Sent Events"""
    
    def generate():
        stream = progress_streamer.get_stream(scan_id)
        if not stream:
            yield format_sse_message({'error': 'Scan not found'})
            return
        
        while True:
            data = stream.get()  # Block until data available
            if data is None:  # Completion signal
                yield format_sse_message({'status': 'complete'})
                break
            yield format_sse_message(data)
    
    return Response(
        stream_with_context(generate()),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Access-Control-Allow-Origin': '*'
        }
    )


@api_bp.route('/scan/dependencies', methods=['POST'])
def scan_dependencies_file():
    """Scan dependencies from uploaded file(s) - async with SSE"""
    try:
        # Handle both 'files' (multiple) and 'file' (single) from frontend
        if 'files' in request.files:
            files = request.files.getlist('files')
        elif 'file' in request.files:
            files = [request.files['file']]
        else:
            return jsonify({'error': 'No files provided'}), 400
        
        if not files or len(files) == 0 or not files[0].filename:
            return jsonify({'error': 'No files selected'}), 400
        
        print(f"Received {len(files)} file(s) for dependency scan")
        
        # Extract files to temp directory
        temp_dir, saved_files = extract_uploaded_files(files)
        
        # If single file, scan that file directly
        # If multiple files, scan the directory
        if len(saved_files) == 1:
            scan_path = saved_files[0]
            print(f"Scanning single file: {scan_path}")
        else:
            scan_path = temp_dir
            print(f"Scanning directory: {scan_path}")
        
        # Create scan ID and stream
        global scan_counter
        scan_counter += 1
        scan_id = scan_counter
        
        progress_streamer.create_stream(scan_id)
        
        # Start scan in background thread
        file_names = [os.path.basename(f) for f in saved_files]
        scan_name = file_names[0] if len(file_names) == 1 else f"{len(file_names)} files - Dependency Scan"
        
        Thread(target=run_scan_with_progress, args=('dependency', scan_path, scan_id)).start()
        
        # Store initial scan record
        scan_history.append({
            'id': scan_id,
            'name': scan_name,
            'timestamp': datetime.now().isoformat(),
            'type': 'dependency',
            'status': 'running'
        })
        
        return jsonify({
            'success': True,
            'scanId': scan_id,
            'streamUrl': f'/api/scan/stream/{scan_id}'
        }), 202  # Accepted
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@api_bp.route('/scan/code', methods=['POST'])
def scan_code_file():
    """Scan code from uploaded file(s) - async with SSE"""
    try:
        if 'files' in request.files:
            files = request.files.getlist('files')
        elif 'file' in request.files:
            files = [request.files['file']]
        else:
            return jsonify({'error': 'No files provided'}), 400
        
        if not files or len(files) == 0 or not files[0].filename:
            return jsonify({'error': 'No files selected'}), 400
        
        print(f"Received {len(files)} file(s) for code scan")
        
        # Extract files
        temp_dir, saved_files = extract_uploaded_files(files)
        
        # If single file, scan that file directly
        if len(saved_files) == 1:
            scan_path = saved_files[0]
            print(f"Scanning single code file: {scan_path}")
        else:
            scan_path = temp_dir
            print(f"Scanning directory: {scan_path}")
        
        global scan_counter
        scan_counter += 1
        scan_id = scan_counter
        
        progress_streamer.create_stream(scan_id)
        
        file_names = [os.path.basename(f) for f in saved_files]
        scan_name = file_names[0] if len(file_names) == 1 else f"{len(file_names)} files - Code Scan"
        
        Thread(target=run_scan_with_progress, args=('code', scan_path, scan_id)).start()
        
        scan_history.append({
            'id': scan_id,
            'name': scan_name,
            'timestamp': datetime.now().isoformat(),
            'type': 'code',
            'status': 'running'
        })
        
        return jsonify({
            'success': True,
            'scanId': scan_id,
            'streamUrl': f'/api/scan/stream/{scan_id}'
        }), 202
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@api_bp.route('/scan/full', methods=['POST'])
def full_scan_endpoint():
    """Run comprehensive scan on uploaded files - async with SSE"""
    try:
        if 'files' in request.files:
            files = request.files.getlist('files')
        elif 'file' in request.files:
            files = [request.files['file']]
        else:
            return jsonify({'error': 'No files provided'}), 400
        
        scan_code_flag = request.form.get('scanCode', 'true').lower() == 'true'
        
        if not files or len(files) == 0 or not files[0].filename:
            return jsonify({'error': 'No files selected'}), 400
        
        print(f"Received {len(files)} file(s) for full scan")
        
        # Extract files
        temp_dir, saved_files = extract_uploaded_files(files)
        
        # Use directory for scanning
        scan_path = temp_dir
        print(f"Full scanning directory: {scan_path}")
        
        global scan_counter
        scan_counter += 1
        scan_id = scan_counter
        
        progress_streamer.create_stream(scan_id)
        
        file_names = [os.path.basename(f) for f in saved_files]
        scan_name = file_names[0] if len(file_names) == 1 else f"{len(file_names)} files - Full Scan"
        
        Thread(target=run_scan_with_progress, args=('full', scan_path, scan_id, scan_code_flag)).start()
        
        scan_history.append({
            'id': scan_id,
            'name': scan_name,
            'timestamp': datetime.now().isoformat(),
            'type': 'full',
            'status': 'running'
        })
        
        return jsonify({
            'success': True,
            'scanId': scan_id,
            'streamUrl': f'/api/scan/stream/{scan_id}'
        }), 202
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@api_bp.route('/scan/result/<int:scan_id>', methods=['GET'])
def get_cached_scan_result(scan_id):
    """Get cached scan result after completion"""
    if scan_id in scan_results_cache:
        result = scan_results_cache[scan_id]
        
        # Update scan history with result
        for scan in scan_history:
            if scan['id'] == scan_id:
                scan['result'] = result
                scan['status'] = 'completed'
                break
        
        return jsonify({
            'success': True,
            'scanId': scan_id,
            **result
        }), 200
    else:
        return jsonify({'error': 'Scan not found or still running'}), 404


@api_bp.route('/scan/results/<int:scan_id>', methods=['GET'])
def get_scan_results(scan_id):
    """Get specific scan results by ID (for dashboard clicks)"""
    try:
        scan = next((s for s in scan_history if s['id'] == scan_id), None)
        
        if not scan:
            return jsonify({'error': 'Scan not found'}), 404
        
        return jsonify({
            'id': scan['id'],
            'name': scan['name'],
            'timestamp': scan['timestamp'],
            'type': scan['type'],
            **scan.get('result', {})
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/scan/history', methods=['GET'])
def get_scan_history():
    """Get all scan history"""
    try:
        formatted_history = []
        
        for scan in reversed(scan_history):
            result = scan.get('result', {})
            severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
            
            for vuln in result.get('vulnerabilities', []):
                severity = vuln.get('severity', '').lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1
            
            formatted_history.append({
                'id': scan['id'],
                'name': scan['name'],
                'createdAt': scan['timestamp'],
                'type': scan['type'],
                **severity_counts
            })
        
        return jsonify(formatted_history), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/scan/statistics', methods=['GET'])
def get_statistics():
    """Get overall statistics"""
    try:
        total_scans = len(scan_history)
        total_vulns = 0
        critical_issues = 0
        
        for scan in scan_history:
            result = scan.get('result', {})
            vulns = result.get('vulnerabilities', [])
            total_vulns += len(vulns)
            critical_issues += sum(1 for v in vulns if v.get('severity', '').upper() == 'CRITICAL')
        
        return jsonify({
            'totalScans': total_scans,
            'totalVulnerabilities': total_vulns,
            'criticalIssues': critical_issues,
            'resolvedIssues': 0
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@api_bp.route('/scan/export/<int:scan_id>', methods=['GET'])
def export_scan_results(scan_id):
    """Export scan results as CSV or JSON"""
    try:
        export_format = request.args.get('format', 'csv')
        scan = next((s for s in scan_history if s['id'] == scan_id), None)
        
        if not scan:
            return jsonify({'error': 'Scan not found'}), 404
        
        file_path = generate_export_file(scan, export_format)
        
        return send_file(
            file_path,
            as_attachment=True,
            download_name=f'scan-{scan_id}.{export_format}'
        )
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ============= AI SUMMARY ENDPOINTS =============

@api_bp.route('/scan/ai-summary/<int:scan_id>', methods=['POST'])
def generate_ai_summary(scan_id):
    """Generate AI-powered summary of scan results"""
    try:
        # Check if AI summary already exists for this scan
        if scan_id in ai_summaries_cache:
            return jsonify({
                'success': True,
                'scanId': scan_id,
                'cached': True,
                **ai_summaries_cache[scan_id]
            }), 200
        
        # Get scan from history
        scan = next((s for s in scan_history if s['id'] == scan_id), None)
        if not scan:
            # Try cache
            if scan_id in scan_results_cache:
                scan_result = scan_results_cache[scan_id]
            else:
                return jsonify({'error': 'Scan not found'}), 404
        else:
            scan_result = scan.get('result', {})
        
        # Check if GROQ_API_KEY is available
        api_key = os.getenv('GROQ_API_KEY')
        if not api_key:
            return jsonify({
                'error': 'AI analysis not configured',
                'message': 'GROQ_API_KEY environment variable not set'
            }), 503
        
        # Import analyzer
        from src.ai.llm_analyzer import get_analyzer
        
        analyzer = get_analyzer()
        
        # Generate AI summary
        ai_result = analyzer.analyze_report(scan_result)
        
        # Cache the AI summary for this scan
        ai_summaries_cache[scan_id] = ai_result
        
        # Also update scan history with AI summary
        for s in scan_history:
            if s['id'] == scan_id:
                s['ai_summary'] = ai_result
                break
        
        return jsonify({
            'success': True,
            'scanId': scan_id,
            'cached': False,
            **ai_result
        }), 200
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'error': str(e),
            'message': 'Failed to generate AI summary'
        }), 500


@api_bp.route('/scan/ai-summary/<int:scan_id>', methods=['GET'])
def get_cached_ai_summary(scan_id):
    """Get cached AI summary if it exists"""
    try:
        # Check cache first
        if scan_id in ai_summaries_cache:
            return jsonify({
                'success': True,
                'scanId': scan_id,
                'exists': True,
                **ai_summaries_cache[scan_id]
            }), 200
        
        # Check if scan exists and has AI summary
        scan = next((s for s in scan_history if s['id'] == scan_id), None)
        if scan and 'ai_summary' in scan:
            # Cache it for future requests
            ai_summaries_cache[scan_id] = scan['ai_summary']
            return jsonify({
                'success': True,
                'scanId': scan_id,
                'exists': True,
                **scan['ai_summary']
            }), 200
        
        return jsonify({
            'success': True,
            'scanId': scan_id,
            'exists': False
        }), 200
        
    except Exception as e:
        return jsonify({
            'error': str(e),
            'exists': False
        }), 500
