# VirusTotal IoC Scanner

A Flask web application for scanning Indicators of Compromise (IoCs) using the VirusTotal API. Supports both single IoC scans and batch CSV uploads with SQLite database storage for scan history.

## Features

- **Single IoC Scanning**: Scan individual URLs, file hashes, domains, and IP addresses
- **Batch CSV Upload**: Upload CSV files containing multiple IoCs for bulk scanning
- **SQLite Database**: Store and retrieve scan results with timestamps
- **Scan History**: View and search through previous scans
- **Responsive UI**: Clean Bootstrap-based interface
- **Export Results**: Export batch scan results to CSV
- **Raw Data Viewing**: Access complete VirusTotal API responses

## Supported IoC Types

- **URLs**: `https://example.com`
- **File Hashes**: MD5, SHA1, SHA256
- **Domains**: `example.com`
- **IP Addresses**: `8.8.8.8`

## Prerequisites

- Python 3.7+
- VirusTotal API Key (free account available at [virustotal.com](https://www.virustotal.com))

## Installation

1. **Clone or navigate to the project directory**:
   ```bash
   cd /home/oronsw/Documents/vt-scan
   ```

2. **Create and activate virtual environment**:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Set up environment variables**:
   ```bash
   # Copy the sample environment file
   cp .env.sample .env
   
   # Edit .env file and add your VirusTotal API key
   nano .env
   ```

   Add your VirusTotal API key to the `.env` file:
   ```
   VIRUSTOTAL_API_KEY=your_actual_api_key_here
   ```

   Alternatively, export it directly:
   ```bash
   export VIRUSTOTAL_API_KEY=your_actual_api_key_here
   ```

## Configuration

The application uses the following environment variables:

| Variable | Description | Default |
|----------|-------------|---------|
| `VIRUSTOTAL_API_KEY` | VirusTotal API key (required) | None |
| `SECRET_KEY` | Flask secret key | `dev-key-change-in-production` |
| `DB_PATH` | SQLite database file path | `vt_scans.db` |
| `UPLOAD_FOLDER` | Upload directory for CSV files | `uploads` |
| `MAX_CONTENT_LENGTH` | Maximum file upload size in bytes | `16777216` (16MB) |
| `MAX_BATCH_SIZE` | Maximum IoCs per batch upload | `100` |

## Running the Application

1. **Activate virtual environment** (if not already active):
   ```bash
   source venv/bin/activate
   ```

2. **Start the Flask application**:
   ```bash
   python app.py
   ```

   Or using Flask CLI:
   ```bash
   export FLASK_APP=app.py
   flask run
   ```

3. **Access the application**:
   Open your web browser and go to `http://localhost:5000`

## Usage

### Single IoC Scan
1. Go to the home page
2. Enter an IoC (URL, hash, domain, or IP)
3. Click "Scan IoC"
4. View results with detection statistics

### Batch CSV Upload
1. Navigate to "Batch Upload"
2. Prepare a CSV file with one IoC per line:
   ```
   https://example.com
   malicious-site.net
   8.8.8.8
   d41d8cd98f00b204e9800998ecf8427e
   ```
3. Upload the file
4. View batch results with export option

### Scan History
- View all previous scans
- Search by IoC content
- Click on individual scans for detailed results
- Access raw VirusTotal API responses

## API Rate Limits

VirusTotal has API rate limits:
- **Free API**: 4 requests per minute, 500 requests per day
- **Premium API**: Higher limits available

The application includes:
- Batch size limits (default: 100 IoCs)
- Concurrent request limiting (3 simultaneous requests)
- Error handling for quota exceeded scenarios

## Database Schema

The SQLite database contains a `scans` table with the following structure:

```sql
CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    scan_id TEXT,
    status TEXT,
    verdict TEXT,
    malicious_count INTEGER DEFAULT 0,
    suspicious_count INTEGER DEFAULT 0,
    harmless_count INTEGER DEFAULT 0,
    undetected_count INTEGER DEFAULT 0,
    date_scanned TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    raw_json TEXT,
    UNIQUE(ioc, ioc_type)
);
```

## Project Structure

```
vt-scan/
├── app.py              # Main Flask application
├── config.py           # Configuration management
├── db.py               # Database operations
├── vt_client.py        # VirusTotal API client
├── requirements.txt    # Python dependencies
├── .env.sample         # Sample environment variables
├── README.md           # This file
├── templates/          # HTML templates
│   ├── base.html
│   ├── index.html
│   ├── scan_result.html
│   ├── batch_upload.html
│   ├── batch_results.html
│   ├── history.html
│   ├── scan_detail.html
│   └── error.html
├── static/             # Static files (CSS, JS, images)
├── uploads/            # CSV upload directory
└── venv/               # Python virtual environment
```

## Security Considerations

- Store your VirusTotal API key securely
- Use environment variables, not hardcoded keys
- The application runs in debug mode by default - change for production
- Consider implementing user authentication for multi-user deployments
- Regularly update dependencies for security patches

## Troubleshooting

### Common Issues

1. **"Configuration error: VIRUSTOTAL_API_KEY environment variable is required"**
   - Ensure your API key is properly set in the `.env` file or environment

2. **"externally-managed-environment" error**
   - Use the virtual environment: `source venv/bin/activate`

3. **API quota exceeded**
   - Wait for quota reset or upgrade to premium API
   - Reduce batch sizes for large uploads

4. **Database locked errors**
   - Ensure no other instances are running
   - Check file permissions on the database

### Debugging

Enable Flask debug mode:
```bash
export FLASK_DEBUG=1
python app.py
```

Check logs for detailed error information.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is for educational and security research purposes. Please respect VirusTotal's terms of service and API usage guidelines.

## Acknowledgments

- VirusTotal for providing the threat intelligence API
- Flask and Bootstrap for the web framework and UI components
- The cybersecurity community for IoC sharing and threat intelligence