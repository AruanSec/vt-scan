import os
import csv
import json
from io import StringIO
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_from_directory
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge
from config import Config
from db import init_db, insert_scan_result, fetch_recent_scans, fetch_scan_by_id, search_scans, get_scan_statistics
from vt_client import VTClient

app = Flask(__name__)

def create_app():
    """Application factory"""
    app = Flask(__name__)
    
    try:
        # Load configuration
        Config.validate_config()
        app.config['SECRET_KEY'] = Config.SECRET_KEY
        app.config['UPLOAD_FOLDER'] = Config.UPLOAD_FOLDER
        app.config['MAX_CONTENT_LENGTH'] = Config.MAX_CONTENT_LENGTH
        
        # Create upload directory if it doesn't exist
        os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
        
        # Initialize database
        init_db()
        
        # Initialize VirusTotal client
        app.vt_client = VTClient()
        
        return app
        
    except ValueError as e:
        print(f"Configuration error: {e}")
        print("Please set the VIRUSTOTAL_API_KEY environment variable.")
        exit(1)

def allowed_file(filename):
    """Check if uploaded file has allowed extension"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in Config.ALLOWED_EXTENSIONS

def parse_csv_content(content):
    """Parse CSV content and extract IoCs"""
    iocs = []
    try:
        csv_reader = csv.reader(StringIO(content))
        for row in csv_reader:
            if row:  # Skip empty rows
                # Take the first column or the entire row if it's a single value
                ioc = row[0].strip() if len(row) == 1 else ','.join(row).strip()
                if ioc and not ioc.startswith('#'):  # Skip comments
                    iocs.append(ioc)
    except csv.Error as e:
        raise ValueError(f"CSV parsing error: {e}")
    
    return iocs

@app.route('/')
def index():
    """Home page with single IoC scan form"""
    stats = get_scan_statistics()
    return render_template('index.html', stats=stats)

@app.route('/scan', methods=['POST'])
def scan_single():
    """Handle single IoC scan"""
    ioc = request.form.get('ioc', '').strip()
    
    if not ioc:
        flash('Please enter an IoC to scan.', 'error')
        return redirect(url_for('index'))
    
    try:
        # Scan the IoC
        result = app.vt_client.scan_ioc_sync(ioc)
        
        # Store result in database
        insert_scan_result(
            ioc=result['ioc'],
            ioc_type=result['ioc_type'],
            scan_id=result.get('scan_id'),
            status=result['status'],
            verdict=result['verdict'],
            raw_response=result.get('raw_response'),
            stats=result.get('stats')
        )
        
        if result['status'] == 'error':
            flash(f"Scan failed: {result.get('error', 'Unknown error')}", 'error')
        elif result['status'] == 'not_found':
            flash(f"IoC not found in VirusTotal database: {ioc}", 'warning')
        else:
            flash(f"Scan completed successfully for {ioc}", 'success')
        
        return render_template('scan_result.html', result=result)
        
    except Exception as e:
        flash(f"Error during scan: {str(e)}", 'error')
        return redirect(url_for('index'))

@app.route('/batch')
def batch_upload():
    """Batch upload page"""
    return render_template('batch_upload.html')

@app.route('/batch_scan', methods=['POST'])
def batch_scan():
    """Handle batch CSV upload and scanning"""
    if 'file' not in request.files:
        flash('No file selected.', 'error')
        return redirect(url_for('batch_upload'))
    
    file = request.files['file']
    
    if file.filename == '':
        flash('No file selected.', 'error')
        return redirect(url_for('batch_upload'))
    
    if not allowed_file(file.filename):
        flash('Invalid file type. Please upload a CSV file.', 'error')
        return redirect(url_for('batch_upload'))
    
    try:
        # Read and parse CSV content
        content = file.read().decode('utf-8')
        iocs = parse_csv_content(content)
        
        if not iocs:
            flash('No valid IoCs found in the uploaded file.', 'error')
            return redirect(url_for('batch_upload'))
        
        # Limit batch size to avoid API quota issues
        if len(iocs) > Config.MAX_BATCH_SIZE:
            flash(f'Too many IoCs. Maximum allowed: {Config.MAX_BATCH_SIZE}. Found: {len(iocs)}', 'error')
            return redirect(url_for('batch_upload'))
        
        # Scan IoCs using batch processing
        results = app.vt_client.batch_scan_iocs_sync(iocs, max_concurrent=3)
        
        # Store results in database
        successful_scans = 0
        for result in results:
            try:
                insert_scan_result(
                    ioc=result['ioc'],
                    ioc_type=result['ioc_type'],
                    scan_id=result.get('scan_id'),
                    status=result['status'],
                    verdict=result['verdict'],
                    raw_response=result.get('raw_response'),
                    stats=result.get('stats')
                )
                
                if result['status'] not in ['error', 'not_found']:
                    successful_scans += 1
                    
            except Exception as e:
                print(f"Error storing result for {result['ioc']}: {e}")
        
        flash(f'Batch scan completed. Processed: {len(results)}, Successful: {successful_scans}', 'success')
        return render_template('batch_results.html', results=results, total=len(results), successful=successful_scans)
        
    except Exception as e:
        flash(f'Error processing file: {str(e)}', 'error')
        return redirect(url_for('batch_upload'))

@app.route('/history')
def history():
    """View scan history"""
    page = request.args.get('page', 1, type=int)
    search_query = request.args.get('search', '')
    
    if search_query:
        scans = search_scans(search_query)
    else:
        scans = fetch_recent_scans(50)  # Limit to 50 recent scans
    
    stats = get_scan_statistics()
    return render_template('history.html', scans=scans, stats=stats, search_query=search_query)

@app.route('/scan/<int:scan_id>')
def scan_detail(scan_id):
    """View detailed scan result"""
    scan = fetch_scan_by_id(scan_id)
    
    if not scan:
        flash('Scan not found.', 'error')
        return redirect(url_for('history'))
    
    # Parse raw JSON for display
    raw_data = None
    if scan['raw_json']:
        try:
            raw_data = json.loads(scan['raw_json'])
        except json.JSONDecodeError:
            raw_data = None
    
    return render_template('scan_detail.html', scan=scan, raw_data=raw_data)

@app.route('/api/stats')
def api_stats():
    """API endpoint for statistics"""
    stats = get_scan_statistics()
    return jsonify(dict(stats))

@app.errorhandler(413)
def too_large(e):
    """Handle file too large error"""
    flash('File too large. Maximum size is 16MB.', 'error')
    return redirect(url_for('batch_upload'))

@app.errorhandler(500)
def internal_error(error):
    """Handle internal server errors"""
    flash('An internal error occurred. Please try again.', 'error')
    return render_template('error.html'), 500

if __name__ == '__main__':
    app = create_app()
    app.run(debug=True, host='0.0.0.0', port=5000)
