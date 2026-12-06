//script.js powers the upload/analysis/results/legend pages)

//Settings: Row Limit/Severity Order/Groups/Threat Names/Error Codes/Colors
const MAX_PANEL_ROWS = 500;

const GROUPS = {
    emerg: "High",
     alert: "High",
      crit: "High",
       error: "Medium",
        warn: "Medium",

    notice: "Low",
     info: "Low",
      debug: "Low",
       unknown: "Unclassified"
};

const GROUP_COLOR = { 
    High: "#c00000",
     Medium: "#c07000",
      Low: "#2f7d32",
       Unclassified: "#606060"
     };

const THREATS = ["SQL Injection", "Path Traversal", "XSS", "Scanner Activity", "Brute Force"];

const ERROR_CODES = {
    2: "No such file or directory", 
    13: "Permission denied", 
    28: "No space left on device",
    104: "Connection reset by peer",
     110: "Connection timed out",
      111: "Connection refused"
};

const UPLOAD_ERRORS = {
    type: "This format is not supported. Please upload files ending in .log or .txt.",
    size: "That file is too large. The limit is 20 MB."
};

//State: Memory containing all entries/current entires/refresh timer
let allRows = [],
 visibleRows = [], 
 refreshTimer = null,
  messageTimer = null;

//Helpers: Shortcuts that find data by id/listen for any events/build elements
const $ = id => document.getElementById(id);
const on = (id, event, handler) => $(id).addEventListener(event, handler);

function make(tag, className = "", text = "") {
    const element = document.createElement(tag);
    element.className = className;
    element.textContent = text;
    return element;
}

//getJSON: Asks the Flask server for data and reports failed requests)
async function getJSON(url, options) {
    const response = await fetch(url, options);
    if (!response.ok) throw new Error(`Request failed for: ${url} (${response.status})`);
    return response.json();
}

//drawChart: Bar Graph (Hidden when there is nothing to show)
function drawChart(id, items, color) {
    const chart = $(id);
    const max = Math.max(...items.map(item => item.count));
    chart.hidden = !items.length;
    chart.querySelector(".bars").replaceChildren(...items.map(({ name, count }) => {
        const row = make("div", "bar-row");
        const track = make("div", "bar-track");
        const fill = make("div", "bar-fill");
        fill.style.width = `${(count / max) * 100}%`;
        fill.style.background = color(name);
        track.append(fill);
        row.append(make("span", "bar-label", chart.id === "chartLevels" ? name.toUpperCase() : name),
            track, make("strong", "bar-count", count));
        return row;
    }));
}

//Load Page: Analysis gets totals/charts while Results gets buttons/entries)
async function loadPage() {
    const summary = await getJSON("/api/summary");

    //Fixed Order: Charts list levels/threats in the same order
    const sortBy = (items, order) => items.sort((a, b) => order.indexOf(a.name) - order.indexOf(b.name));
    if ($("totalLogs")) {
        const navy = () => "#0a246a";
        $("totalLogs").textContent = summary.total;
        drawChart("chartLevels", sortBy(summary.levels, Object.keys(GROUPS)), name => GROUP_COLOR[GROUPS[name]]);
        drawChart("chartThreats", sortBy(summary.threats, THREATS), navy);
        drawChart("chartIps", summary.ips, navy);
        return;
    }
    const counts = Object.fromEntries(summary.levels.map(level => [level.name, level.count]));
    document.querySelectorAll(".chip").forEach(chip => {
        const count = counts[chip.dataset.level] ?? 0;
        chip.classList.toggle("empty", count === 0);
        chip.title = `${count} ${count === 1 ? "entry" : "entries"}`;
    });
    allRows = await getJSON("/api/entries");
    renderPanel();
}

//Entry List: Pressed levels/search/threat filter. Additionally, no level pressed means all entries show)
function renderPanel() {
    const pressed = [...document.querySelectorAll(".chip.active")];
    const levels = pressed.map(chip => chip.dataset.level);
    const search = $("searchBox").value.trim().toLowerCase();
    const threat = $("threatFilter").value;
    visibleRows = allRows.filter(row =>
        (!levels.length || levels.includes(row.level.toLowerCase())) &&
        (!threat || (threat === "__any" ? row.reason : row.reason === threat)) &&
        [row.time, row.level, row.client_ip, row.reason, row.message, row.path, row.raw]
            .join(" ").toLowerCase().includes(search));
    const shown = visibleRows.slice(0, MAX_PANEL_ROWS);

    $("levelTitle").textContent = pressed.length
        ? `${pressed.map(chip => chip.textContent).join(" - ")} entries` : "All entries";
    $("matchCount").textContent = visibleRows.length > shown.length
        ? `Showing ${shown.length} of ${visibleRows.length} matches (export to get all)`
        : `${visibleRows.length} of ${allRows.length} shown`;
    $("levelTable").replaceChildren(...shown.flatMap(buildEntry));
    if (!shown.length) {
        const row = make("tr");
        row.appendChild(make("td", "", "No entries match.")).colSpan = 6;
        $("levelTable").append(row);
    }
}

//One Entry: Clickable rows show hidden details
function buildEntry(row) {
    const level = row.level.toLowerCase();
    const entry = make("tr", `entry-row lvl-${level}${row.reason ? " suspicious" : ""}`);
    entry.tabIndex = 0;
    entry.setAttribute("aria-expanded", "false");

    const lineCell = make("td", "line-cell", row.line_number);
    const chevron = make("span", "chevron");
    chevron.setAttribute("aria-hidden", "true");
    lineCell.prepend(chevron);
    entry.append(lineCell,
        make("td", "", row.time ?? "N/A"),
        make("td", "level-cell", level.toUpperCase()),
        make("td", "", row.client_ip ?? "—"),
        make("td", "", row.reason ?? ""),
        make("td", "message-cell", row.message));

    const detail = make("tr", "detail-row");
    detail.hidden = true;
    const cell = make("td");
    cell.colSpan = 6;
    cell.append(buildDetails(row));
    detail.append(cell);

    const toggle = () => {
        detail.hidden = !detail.hidden;
        entry.classList.toggle("open", !detail.hidden);
        entry.setAttribute("aria-expanded", String(!detail.hidden));
    };
    entry.addEventListener("click", toggle);
    entry.addEventListener("keydown", event => {
        if (event.key !== "Enter" && event.key !== " ") return;
        event.preventDefault();
        toggle();
    });
    return [entry, detail];
}

//Details Box: Everything pulled from the line and analyzed for any threat. Also shows original text displayed in the code
function buildDetails(row) {
    const box = make("div", "entry-details");
    const list = make("dl", "detail-grid");
    const others = row.ip_count - 1;
    const fields = [
        ["Line in file", `${row.line_number} of ${row.source_file}`],
        ["Timestamp", row.time ?? "Not recorded"],
        ["Severity", `${row.level} (${GROUPS[row.level.toLowerCase()]} priority)`],
        ["Client IP", !row.client_ip ? "Not recorded" : others > 0
            ? `${row.client_ip} (${others} other ${others === 1 ? "entry" : "entries"} from this IP)`
            : `${row.client_ip} (only entry from this IP)`],
        ["Server module", row.module],
        ["Error code", row.error_code == null ? null : `${row.error_code}: ${ERROR_CODES[row.error_code] ?? "System error"}`],
        ["Requested path", row.path],
        ["Tool / user agent", row.user_agent]
    ];
    for (const [label, value] of fields) {
        if (value) list.append(make("dt", "", label), make("dd", "", value));
    }
    const threat = make("div", row.reason ? "threat-box" : "safe-box",
        row.reason ? "" : "No threat pattern matched this line.");
    if (row.reason) {
        const matched = make("p", "matched");
        matched.append(make("strong", "", "Matched text: "), row.matched);
        threat.append(make("h4", "", `Threat: ${row.reason}`), matched);
    }
    box.append(list, threat, make("p", "raw-label", "Original log line"), make("pre", "raw-line", row.raw));
    return box;
}

//Exports: Downloads the entries as CSV or JSON files)
function exportRows(kind) {
    if (!visibleRows.length) return;
    const columns = ["line_number", "time", "level", "client_ip", "reason", "matched", "path", "message", "raw"];

    //Safe CSV: Stops Excel from running log text as a formula
    const cell = value => {
        let text = String(value ?? "");
        if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
        return `"${text.replace(/"/g, '""')}"`;
    };
    const text = kind === "json"
        ? JSON.stringify(visibleRows, null, 2)
        : [columns.join(","), ...visibleRows.map(row => columns.map(c => cell(row[c])).join(","))].join("\r\n");
    const link = make("a");
    link.href = URL.createObjectURL(new Blob([text], { type: kind === "json" ? "application/json" : "text/csv" }));
    link.download = `security-log-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.${kind}`;
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(link.href);
}

//Brief Message: Appears for auto-refresh, then disappears after 5 seconds
function showStatus(message) {
    clearTimeout(messageTimer);
    $("refreshStatus").textContent = message;
    if (message) messageTimer = setTimeout(() => showStatus(""), 5000);
}

//Update: Re-checks saved logs for any changes
async function refreshNow() {
    let message;
    try {
        await getJSON("/api/refresh", { method: "POST" });
        await loadPage();
        const time = new Date().toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" });
        message = `Page Refreshed: ${time.replace(/\s/g, "")}`;
    } catch (err) {
        console.error(err);
        message = "Refresh failed";
    }
    if ($("autoRefresh").checked) showStatus(message);
}

//Upload Page: Pressing start shows the picker/analyze button
function setupUpload() {
    const input = $("logfile");
    const wrongType = () => input.files[0] && !/\.(log|txt)$/i.test(input.files[0].name);
    const showError = message => {
        $("uploadError").textContent = message;
        $("uploadError").hidden = !message;
    };
    const reveal = () => {
        $("uploadHint").hidden = $("uploadFields").hidden = false;
        $("uploadButton").textContent = "Analyze";
    };
    const code = new URLSearchParams(location.search).get("invalid");
    if (code) {
        reveal();
        showError(UPLOAD_ERRORS[code] ?? UPLOAD_ERRORS.type);
    }
    on("logfile", "change", () => showError(wrongType() ? UPLOAD_ERRORS.type : ""));
    on("uploadForm", "submit", event => {
        if (!$("uploadFields").hidden && input.files[0] && !wrongType()) return;
        event.preventDefault();
        if ($("uploadFields").hidden) reveal();
        else showError(wrongType() ? UPLOAD_ERRORS.type : "");
    });
}

//Start Line: Sets up whichever page is open at the time
document.addEventListener("DOMContentLoaded", () => {
    if ($("uploadForm")) return setupUpload();

    if ($("levelPanel")) {
        document.querySelectorAll(".chip").forEach(chip => chip.addEventListener("click", () => {
            chip.setAttribute("aria-pressed", String(chip.classList.toggle("active")));
            renderPanel();
        }));
        on("searchBox", "input", renderPanel);
        on("threatFilter", "change", renderPanel);
        on("exportCsv", "click", () => exportRows("csv"));
        on("exportJson", "click", () => exportRows("json"));
    }

    //Checkbox: Refreshes page, then every 30 seconds afterwards)
    on("autoRefresh", "change", event => {
        clearInterval(refreshTimer);
        showStatus("");
        if (!event.target.checked) return;
        refreshNow();
        refreshTimer = setInterval(refreshNow, 30000);
    });
    loadPage().catch(err => {
        console.error(err);
        location.href = "/";
    });
});
