--Security Log Analysis System--

A CIS 260 final project that scans Apache web server error logs for any kind of attacks. Upload a .log or .txt file into the program and it will sort every line by Severity Level and/or Flags Threats. Then it will show the results as data configured into charts or data tables

1. --Features--

- Sorts lines by Apache Severity Level (EMERG down to DEBUG)
- Flags 5 threat types: SQL Injection/Path Traversal/XSS/Scanner Activity/Brute Force
- Charts for Severity Levels/Flagged Threats/Top 5 IPs found
- Search box/
- Threat filter
- Clickable Categories along with more click-on details
- Export results as CSV/JSON
- Runs as a single program on Windows/Linux
===================================================================================================================
2. --Quickstart--

1. Download 'LogAnalyzer.exe' from "Releases" folder.
2. Put it in its own folder and double-click 
3. Browser opens to 'http://localhost:5000'.
4. Press "Start", choose a log file, then "Analyze".
5. Close the console window for when you'd like to stop.
===================================================================================================================
3. --Run From Source--

Needs Python 3.9 or newer.
'''''''''''''''''''''''''''''
pip install flask
python flask_mod.py
'''''''''''''''''''''''''''''

Run tests: 'python -m unittest test_app'
===================================================================================================================
4. --Build the .exe--

'''''''''''''''''''''''''''''
pip install pyinstaller
pyinstaller LogAnalyzer.spec
'''''''''''''''''''''''''''''

The program appears in the 'dist' folder.
===================================================================================================================
5. --Project Files--


'flask_mod.py': Web server (Start Here)
'log_analyzer.py': Scans the log file and finds any threats
'config.py': Shared settings that can be configurated
'.html/style.css/'script.js': The web pages and how they look, along with button functionality
===================================================================================================================
6. --Troubleshooting--

- "Browser didn't open:" You can use 'http://localhost:5000' to open manually
- "Window closes right away:" The program is already running. Try to use the step above
- "Format not supported": Only .log and .txt files work in this program
- "Most lines show UNKNOWN:" The file isn't an Apache error log, so it will show up as 'Unknown'
- "Got a Windows warning:" Click "More info" in the box, then "Run anyway" to bypass
===================================================================================================================
7. --FAQ--

"Are my logs sent anywhere?": No. Everything stays on your computer and local
"Where are the Results saved?": In 'scan_results.db' (Next to the exe)
"Can I change the brute-force limit?": Yes! You can change 'BRUTE_FORCE_THRESHOLD' in the 'config.py' file
===================================================================================================================
8. --Limitations--

- Apache error logs only
- One file at a time
- New/Disguised attacks that don't match any patterns can potentially be missed
===================================================================================================================

