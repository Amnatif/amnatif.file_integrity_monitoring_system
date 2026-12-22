"use strict";

// Dashboard state
let allEvents = [];

// DOM elements
const eventsTable = document.getElementById("events-table");
const searchInput = document.getElementById("search-input");
const severityFilter = document.getElementById("severity-filter");
const refreshButton = document.getElementById("refresh-button");


// Update a statistic
function updateStatistic(elementId, value) {
    const element = document.getElementById(elementId);

    if (element) {
        element.textContent = Number.isFinite(value) ? value : 0;
    }
}


// Update overview cards
function updateStatistics(stats) {
    updateStatistic("total-events", stats.total_events);
    updateStatistic("critical-events", stats.critical_events);
    updateStatistic("warning-events", stats.warning_events);
    updateStatistic("information-events", stats.information_events);

    updateStatistic("modified-files", stats.modified_files);
    updateStatistic("new-files", stats.new_files);
    updateStatistic("deleted-files", stats.deleted_files);
}


// Format timestamps
function formatTimestamp(timestamp) {
    if (!timestamp) {
        return "Unknown";
    }

    const date = new Date(timestamp);

    if (Number.isNaN(date.getTime())) {
        return timestamp;
    }

    return date.toLocaleString();
}


// Create a table cell safely
function createCell(value, className = "") {
    const cell = document.createElement("td");

    cell.textContent = String(value ?? "");
    cell.className = className;

    return cell;
}


// Render security events
function renderEvents(events) {
    eventsTable.replaceChildren();

    if (events.length === 0) {
        const row = document.createElement("tr");
        const cell = createCell("No matching security events.");

        cell.colSpan = 5;
        row.appendChild(cell);
        eventsTable.appendChild(row);

        return;
    }

    events.forEach(event => {
        const row = document.createElement("tr");

        row.appendChild(
            createCell(formatTimestamp(event.timestamp))
        );

        row.appendChild(
            createCell(event.event_type)
        );

        row.appendChild(
            createCell(event.file_path, "file-path")
        );

        // Severity badge
        const severityCell = document.createElement("td");
        const badge = document.createElement("span");

        const severity = ["Critical", "Warning", "Information"]
            .includes(event.severity)
            ? event.severity
            : "Information";

        badge.className =
            `badge badge-${severity.toLowerCase()}`;

        badge.textContent = severity;

        severityCell.appendChild(badge);
        row.appendChild(severityCell);

        row.appendChild(
            createCell(event.message)
        );

        eventsTable.appendChild(row);
    });
}


// Filter events
function filterEvents() {
    const searchTerm = searchInput.value.toLowerCase().trim();
    const selectedSeverity = severityFilter.value;

    const filteredEvents = allEvents.filter(event => {
        const searchableText = [
            event.event_type,
            event.file_path,
            event.message,
            event.severity
        ].join(" ").toLowerCase();

        const matchesSearch = searchableText.includes(searchTerm);

        const matchesSeverity =
            selectedSeverity === "All" ||
            event.severity === selectedSeverity;

        return matchesSearch && matchesSeverity;
    });

    renderEvents(filteredEvents);
}


// Update API connection indicator
function updateConnectionStatus(online) {
    const dot = document.getElementById("status-dot");
    const text = document.getElementById("system-status-text");
    const apiStatus = document.getElementById("api-status");

    dot.classList.toggle("online", online);
    dot.classList.toggle("offline", !online);

    text.textContent = online
        ? "Dashboard Connected"
        : "Connection Error";

    apiStatus.textContent = online
        ? "Online"
        : "Offline";
}


// Load dashboard data
async function loadDashboard() {
    try {
        const response = await fetch("/api/dashboard", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error(
                `Server returned status ${response.status}`
            );
        }

        const data = await response.json();

        allEvents = Array.isArray(data.events)
            ? data.events
            : [];

        updateStatistics(data.statistics);
        filterEvents();

        updateConnectionStatus(true);

        document.getElementById("log-status").textContent =
            data.log_available
                ? "Available"
                : "Not found";

        document.getElementById("last-updated").textContent =
            formatTimestamp(data.last_updated);

    } catch (error) {
        console.error("Dashboard update failed:", error);

        updateConnectionStatus(false);

        document.getElementById("log-status").textContent =
            "Unavailable";

        document.getElementById("last-updated").textContent =
            "Update failed";

        // Preserve previously loaded events and statistics.
    }
}


// Event listeners
searchInput.addEventListener("input", filterEvents);
severityFilter.addEventListener("change", filterEvents);
refreshButton.addEventListener("click", loadDashboard);

// CSV Report Export
const exportCsvButton = document.getElementById(
    "export-csv-button"
);
exportCsvButton.addEventListener("click", () => {
    // Request CSV report from Flask
    window.location.href = "/api/export/csv";
});


// Initial dashboard load
loadDashboard();


// Refresh every 10 seconds
setInterval(loadDashboard, 10000);