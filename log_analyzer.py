#re: Regular Expressions
import re

#sqlite3: SQLite v.3 Database Library
import sqlite3

#Counter: Counts how many times each item appears
from collections import Counter

#closing: Closes the database when finished
from contextlib import closing

#config: Database location/Guessing limit
from config import DB_PATH, BRUTE_FORCE_THRESHOLD

#pattern: Builds a search that ignores both upper/lower case text
def pattern(text):
    return re.compile(text, re.I)

#RULES: One search pattern per threat detected
RULES = [
    ("SQL Injection", pattern(r"union(\s|%20|\+)+select|or\s+1=1|sleep\(|information_schema")),
    ("Path Traversal", pattern(r"\.\./|%2e%2e|/etc/passwd")),
    ("XSS", pattern(r"<script|%3cscript|onerror=|javascript:")),
    ("Scanner Activity", pattern(r"sqlmap|nikto|nmap|masscan|dirbuster|wpscan")),
]

#Patterns: Failed logins/client IP/Severity/Any extra details
FAILED_LOGIN = pattern(r"authentication failure|password mismatch|failed password|invalid user")
CLIENT = pattern(r"\[client ([0-9a-f.:]+)\]")

#LEVEL: Reads any [error]/Apache-Style [module:error]
LEVEL = pattern(r"\[([\w-]*:)?(debug|info|notice|warn|error|crit|alert|emerg)\]")
MODULE = pattern(r"\b(mod_[a-z_]+|modsecurity|proxy_util\.c)")
ERROR_CODE = re.compile(r"\((\d+)\)(?=[A-Za-z])")
USER_AGENT = pattern(r"User-Agent:\s*([^)]+)")
REQUEST_URI = pattern(r"REQUEST_URI:\s*(\S+)")
FILE_PATH = re.compile(r"(?<![\w.])(/[^\s\"'():,]+)")
LEADING_BRACKETS = re.compile(r"^(\s*\[[^\]]*\])+\s*")

#COLUMNS: The details stored for every log line
COLUMNS = ["source_file", "line_number", "time", "level", "reason", "matched",
           "client_ip", "module", "error_code", "path", "user_agent", "message", "raw"]

#found: Returns captured text or none at all 
def found(regex, line, group=1):
    match = regex.search(line)
    return match.group(group) if match else None

#get_client_ip: Returns visitor IP without the port number
def get_client_ip(line):
    ip = found(CLIENT, line)
    if ip is None:
        return None
    level = LEVEL.search(line)
    
    #(Note: One colon means IPv4:port
    if ip.count(":") == 1 or (ip.count(":") > 1 and level and level.group(1) is not None):
        ip = ip.rsplit(":", 1)[0]
    return ip

#determine_level: The level written on the line
def determine_level(line):
    return (found(LEVEL, line, 2) or "unknown").capitalize()

#find_brute_force_ips: IPs with too many failed logins
def find_brute_force_ips(lines):
    failures = Counter(get_client_ip(line) for line in lines if FAILED_LOGIN.search(line))
    return {ip for ip, count in failures.items() if ip and count >= BRUTE_FORCE_THRESHOLD}

#find_threat: Returns the category/matched text
def find_threat(line, brute_force_ips=frozenset()):
    for reason, regex in RULES:
        match = regex.search(line)
        if match:
            return reason, match.group(0)
    match = FAILED_LOGIN.search(line)
    if match and get_client_ip(line) in brute_force_ips:
        return "Brute Force", match.group(0)
    return None, None

#parse_line: Turns one log line into every stored field
def parse_line(line, number=1, source_name=None, brute_force_ips=frozenset()):
    reason, matched = find_threat(line, brute_force_ips)
    code = found(ERROR_CODE, line)
    agent = found(USER_AGENT, line)
    return {
        "source_file": source_name,
        "line_number": number,
        
        #time: Bracket at the very start counts
        "time": found(re.compile(r"^\[(.*?)\]"), line),
        "level": determine_level(line),
        "reason": reason,
        "matched": matched,
        "client_ip": get_client_ip(line),
        "module": found(MODULE, line),
        "error_code": int(code) if code else None,
        "path": found(REQUEST_URI, line) or found(FILE_PATH, line),
        "user_agent": agent.strip() if agent else None,
        "message": LEADING_BRACKETS.sub("", line) or line,
        "raw": line,
    }

#init_db: Creates the log table, rebuilding any outdated ones
def init_db(conn):
    existing = {row[1] for row in conn.execute("PRAGMA table_info(log_entries)")}
    if existing and not set(COLUMNS) <= existing:
        conn.execute("DROP TABLE log_entries")
    fields = ", ".join(
        f"{name} {'INTEGER' if name in ('line_number', 'error_code') else 'TEXT'}" for name in COLUMNS)
    conn.execute(f"CREATE TABLE IF NOT EXISTS log_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, {fields})")

    #INDEX: Makes counting entries per IP faster
    conn.execute("CREATE INDEX IF NOT EXISTS log_ip ON log_entries (client_ip)")

#analyze_logs: Reads file/Sorts each line/Saves results
def analyze_logs(log_path, source_name=None):
    with open(log_path, "r", errors="ignore") as file:
        lines = [(number, line.strip()) for number, line in enumerate(file, 1) if line.strip()]
    offenders = find_brute_force_ips(line for _, line in lines)
    rows = (parse_line(line, number, source_name, offenders) for number, line in lines)

    #with: Save Results (Replaces the previous scan; ? marks keep log text from running as SQL)
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        init_db(conn)
        conn.execute("DELETE FROM log_entries")
        conn.executemany(
            f"INSERT INTO log_entries ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
            ([row[column] for column in COLUMNS] for row in rows))
