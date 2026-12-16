# Python Log Analyzer

A command-line tool that analyzes Apache and Nginx access logs (combined log format). It shows who visits your site, what they request, when traffic peaks, and which IP addresses look suspicious. It uses only the Python standard library.

## Features
- Total requests, unique visitors, and data transferred
- Top pages and top IP addresses
- Status code breakdown with 4xx and 5xx error rates
- Requests per hour with a text bar chart
- Detection of suspicious IPs (many 401/403/404 responses), such as vulnerability scanners
- JSON output for use in scripts and dashboards
- Built-in sample log generator for testing
- Streams the file line by line, so large logs are fine
- Malformed lines are skipped and counted

## Requirements
- Python 3.9 or newer
- No external packages

## Usage

Generate a sample log:
```bash
python loganalyzer.py generate access.log --count 2000
```

Analyze a log:
```bash
python loganalyzer.py analyze access.log
```

### Options
| Option | Command | Description |
|--------|---------|-------------|
| `--top N` | analyze | Rows in the top lists (default 5) |
| `--threshold N` | analyze | Error responses before an IP is flagged (default 10) |
| `--json` | analyze | Print the report as JSON |
| `--count N` | generate | Number of lines to generate (default 1000) |
| `--seed N` | generate | Seed for repeatable sample data |

## Example Output
```
========================================================
 WEB SERVER LOG REPORT
========================================================
Requests:      2000
Unique IPs:    25
Data sent:     45.3 MB
4xx errors:    11.4%
5xx errors:    2.0%

Top pages
     412  /
     203  /products
     ...

Requests per hour
  2026-12-17 03:00  ############################## 181
  2026-12-17 04:00  ##########################     158

Suspicious IPs (many 401/403/404 responses)
  198.51.100.23  (100 error responses)
```
(Numbers will differ on your machine.)

## Supported Log Format
The standard combined log format:
```
203.0.113.5 - - [17/Dec/2026:10:15:32 +0000] "GET /products HTTP/1.1" 200 5123
```

## Project Structure
```
python-log-analyzer/
├── loganalyzer.py
├── README.md
├── LICENSE
└── .gitignore
```

## Possible Improvements
- Filter by date range or status code
- Detect brute-force login attempts per minute
- Parse user agents and referrers
- Export reports to CSV or HTML
- Unit tests with `pytest`

## License
MIT
