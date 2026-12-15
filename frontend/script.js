import PostalMime from "https://cdn.jsdelivr.net/npm/postal-mime@4.2.1/dist/esm/postal-mime.js"; 

const emailFile = document.getElementById("emailFile");
const fileName = document.getElementById("fileName");
const analyzeButton = document.getElementById("analyzeButton");
const statusMessage = document.getElementById("statusMessage");
let allAnalysisRecords = [];

let currentHistoryPage = 1;
let historyPageSize = 10;
let totalHistoryRecords = 0;

const API_URL = "http://127.0.0.1:8000/analyze-email";
const HISTORY_API_URL = "http://127.0.0.1:8000/sender-history";
const STATS_API_URL = "http://127.0.0.1:8000/stats";
const ANALYSIS_HISTORY_API_URL = "http://127.0.0.1:8000/analysis-history";
const THREAT_INTELLIGENCE_API_URL = "http://127.0.0.1:8000/threat-intelligence";

async function loadDashboardStats() {
    try {
        const response = await fetch(STATS_API_URL);

        if (!response.ok) {
            throw new Error("Unable to retrieve dashboard statistics.");
        }

        const stats = await response.json();

        document.getElementById("totalAnalyses").textContent =
            stats.total_analyses;

        document.getElementById("highRiskCount").textContent =
            stats.high_risk;

        document.getElementById("mediumRiskCount").textContent =
            stats.medium_risk;

        document.getElementById("lowRiskCount").textContent =
            stats.low_risk;

    } catch (error) {
        console.error("Dashboard statistics error:", error);
    }
}

async function loadThreatIntelligence() {
    try {
        const response = await fetch(THREAT_INTELLIGENCE_API_URL);

        if (!response.ok) {
            throw new Error("Unable to retrieve threat intelligence.");
        }

        const data = await response.json();

        renderThreatOverview(data.overview || {});
        renderSuspiciousUrls(data.suspicious_urls || []);
        renderThreatActivity(data.threat_activity || []);
        renderSenderIntelligence(data.sender_intelligence || []);

    } catch (error) {
        console.error("Threat intelligence loading error:", error);

        const targets = [
            "threatTotalAnalyses",
            "threatHighRisk",
            "threatUniqueUrls",
            "threatHighRiskSenders"
        ];

        targets.forEach(id => {
            const element = document.getElementById(id);
            if (element) element.textContent = "—";
        });

        const urlBody = document.getElementById("suspiciousUrlsBody");
        const senderBody = document.getElementById("senderIntelligenceBody");
        const activity = document.getElementById("threatActivityChart");

        if (urlBody) {
            urlBody.textContent = "";
            const row = urlBody.insertRow();
            const cell = row.insertCell();
            cell.colSpan = 4;
            cell.textContent = "Unable to load suspicious indicators.";
        }

        if (senderBody) {
            senderBody.textContent = "";
            const row = senderBody.insertRow();
            const cell = row.insertCell();
            cell.colSpan = 5;
            cell.textContent = "Unable to load sender intelligence.";
        }

        if (activity) {
            activity.textContent = "Unable to load threat activity.";
        }
    }
}


// Format dates displayed in Threat Intelligence
function formatThreatDate(value) {
    if (!value) return "Unknown";

    const date = new Date(value.replace(" ", "T") + "Z");

    return Number.isNaN(date.getTime())
        ? value
        : date.toLocaleString("en-GB", {
            day: "2-digit",
            month: "short",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit"
        });
}


// Render Threat Overview metrics
function renderThreatOverview(overview) {
    document.getElementById("threatTotalAnalyses").textContent =
        overview.total_analyses ?? 0;

    document.getElementById("threatHighRisk").textContent =
        overview.high_risk_analyses ?? 0;

    document.getElementById("threatUniqueUrls").textContent =
        overview.unique_suspicious_urls ?? 0;

    document.getElementById("threatHighRiskSenders").textContent =
        overview.senders_with_high_risk_history ?? 0;
}


// Render suspicious URL indicators
function renderSuspiciousUrls(urls) {
    const tableBody = document.getElementById("suspiciousUrlsBody");
    tableBody.replaceChildren();

    if (urls.length === 0) {
        const row = tableBody.insertRow();
        const cell = row.insertCell();
        cell.colSpan = 4;
        cell.textContent = "No suspicious URLs recorded.";
        return;
    }

    urls.forEach(item => {
        const row = tableBody.insertRow();

        const urlCell = row.insertCell();
        const occurrencesCell = row.insertCell();
        const indicatorsCell = row.insertCell();
        const dateCell = row.insertCell();

        urlCell.textContent = item.url || "Unknown";
        occurrencesCell.textContent = item.occurrences ?? 0;
        indicatorsCell.textContent =
            Array.isArray(item.indicators) && item.indicators.length
                ? item.indicators.join(", ")
                : "No details recorded";

        dateCell.textContent = formatThreatDate(item.last_seen);
    });
}




// Render threat activity over time
function renderThreatActivity(activityData) {
    const chart = document.getElementById("threatActivityChart");
    chart.replaceChildren();

    if (activityData.length === 0) {
        chart.textContent = "No threat activity recorded.";
        return;
    }

    const maxAnalyses = Math.max(
        1,
        ...activityData.map(item => Number(item.total_analyses) || 0)
    );

    activityData.forEach(item => {
        const total = Math.max(
            0,
            Number(item.total_analyses) || 0
        );

        const row = document.createElement("div");
        row.className = "threat-activity-row";

        const date = document.createElement("span");
        date.className = "threat-activity-date";
        date.textContent = item.date || "Unknown";

        const track = document.createElement("div");
        track.className = "threat-activity-track";

        const bar = document.createElement("div");
        bar.className = "threat-activity-bar";
        bar.style.width = `${(total / maxAnalyses) * 100}%`;

        track.appendChild(bar);

        const count = document.createElement("span");
        count.className = "threat-activity-count";
        count.textContent = `${total} analyses`;

        row.append(date, track, count);
        chart.appendChild(row);
    });
}

// Render sender reputation and recurrence
function renderSenderIntelligence(senders) {
    const tableBody = document.getElementById("senderIntelligenceBody");
    tableBody.replaceChildren();

    if (senders.length === 0) {
        const row = tableBody.insertRow();
        const cell = row.insertCell();
        cell.colSpan = 5;
        cell.textContent = "No sender history recorded.";
        return;
    }

    senders.forEach(item => {
        const row = tableBody.insertRow();

        const senderCell = row.insertCell();
        const analysesCell = row.insertCell();
        const highRiskCell = row.insertCell();
        const latestRiskCell = row.insertCell();
        const dateCell = row.insertCell();

        senderCell.textContent = item.sender || "Unknown";
        analysesCell.textContent = item.total_analyses ?? 0;
        highRiskCell.textContent = item.high_risk_analyses ?? 0;

        const riskBadge = document.createElement("span");
        const riskLevel = (item.latest_risk_level || "UNKNOWN").toLowerCase();

        riskBadge.className = `risk-badge risk-${riskLevel}`;
        riskBadge.textContent = item.latest_risk_level || "UNKNOWN";

        latestRiskCell.appendChild(riskBadge);
        dateCell.textContent = formatThreatDate(item.last_seen);
    });
}

async function loadAnalysisHistory() {
    const historyTableBody = document.getElementById("historyTableBody");
    const historyCount = document.getElementById("historyCount");
    const historyStatus = document.getElementById("historyStatus");

    try {
        historyStatus.textContent = "Loading analysis records...";

        const searchTerm = document
            .getElementById("historySearch")
            .value.trim();

        const selectedRisk = document
            .getElementById("riskFilter")
            .value;

        const params = new URLSearchParams({
            limit: historyPageSize,
            offset: (currentHistoryPage - 1) * historyPageSize,
            search: searchTerm,
            risk: selectedRisk
        });

        const response = await fetch(
            `${ANALYSIS_HISTORY_API_URL}?${params.toString()}`
        );

        if (!response.ok) {
            throw new Error("Unable to retrieve analysis history.");
        }

        const data = await response.json();

        allAnalysisRecords = data.analyses || [];
        totalHistoryRecords = data.total || 0;

        renderAnalysisHistory();

        historyStatus.textContent = "";

    } catch (error) {
        console.error("History loading error:", error);

        historyStatus.textContent = "Unable to load analysis history.";
        historyCount.textContent = "History unavailable";

        historyTableBody.replaceChildren();

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 6;
        cell.textContent = "Could not retrieve analysis records.";

        row.appendChild(cell);
        historyTableBody.appendChild(row);
    }
}

// Open the details modal for a selected analysis

// Open the details modal for a selected analysis
function openAnalysisDetails(record) {
    const modal = document.getElementById("analysisDetailsModal");
    const content = document.getElementById("analysisDetailsContent");

    content.replaceChildren();

    // Report summary
    const summary = document.createElement("div");
    summary.className = "modal-summary";

    const score = Number(record.risk_score) || 0;
    const riskLevel = (record.risk_level || "UNKNOWN").toUpperCase();

    const scoreSection = document.createElement("div");
    scoreSection.className = "risk-score-section";

    const scoreLabel = document.createElement("span");
    scoreLabel.textContent = "Risk Score";

    const scoreValue = document.createElement("strong");
    scoreValue.className = "risk-score-value";
    scoreValue.textContent = `${score}/100`;

    const progressTrack = document.createElement("div");
    progressTrack.className = "risk-progress-track";

    const progressBar = document.createElement("div");
    progressBar.className = `risk-progress-fill risk-${riskLevel.toLowerCase()}`;
    progressBar.style.width = `${Math.min(100, Math.max(0, score))}%`;

    progressTrack.appendChild(progressBar);
    scoreSection.append(scoreLabel, scoreValue, progressTrack);

    const levelBadge = document.createElement("span");
    levelBadge.className = `modal-risk-badge risk-${riskLevel.toLowerCase()}`;
    levelBadge.textContent = riskLevel;

    summary.append(scoreSection, levelBadge);
    content.appendChild(summary);

    // General information
    const infoSection = document.createElement("section");
    infoSection.className = "modal-section";

    const infoHeading = document.createElement("h3");
    infoHeading.textContent = "General Information";
    infoSection.appendChild(infoHeading);

    function addDetail(label, value) {
        const detail = document.createElement("p");
        detail.className = "modal-detail";

        const strong = document.createElement("strong");
        strong.textContent = `${label}: `;

        const valueText = document.createElement("span");
        valueText.textContent = String(value);

        detail.append(strong, valueText);
        infoSection.appendChild(detail);
    }

    addDetail("Record ID", record.id);
    addDetail("Date", record.analyzed_at || "Unknown");
    addDetail("Sender", record.sender || "Unknown");
    addDetail("Subject", record.subject || "No subject");

    content.appendChild(infoSection);

    // Detected risk indicators
    const indicatorsSection = document.createElement("section");
    indicatorsSection.className = "modal-section";

    const indicatorsHeading = document.createElement("h3");
    indicatorsHeading.textContent = "Detected Risk Indicators";
    indicatorsSection.appendChild(indicatorsHeading);

    const indicators = record.detected_indicators || [];

    if (indicators.length > 0) {
        const list = document.createElement("ul");
        list.className = "risk-indicator-list";

        indicators.forEach(indicator => {
            const item = document.createElement("li");
            item.className = "risk-indicator-item";

            const name = document.createElement("span");
            name.textContent = indicator.indicator;

            const points = document.createElement("strong");
            points.textContent = `+${indicator.points} pts`;

            item.append(name, points);
            list.appendChild(item);
        });

        indicatorsSection.appendChild(list);
    } else {
        const message = document.createElement("p");
        message.className = "modal-muted";
        message.textContent = "No risk indicators recorded.";
        indicatorsSection.appendChild(message);
    }

    content.appendChild(indicatorsSection);

    // Security recommendations
    const recommendationsSection = document.createElement("section");
    recommendationsSection.className = "modal-section recommendations-section";

    const recommendationsHeading = document.createElement("h3");
    recommendationsHeading.textContent = "Security Recommendations";

    const recommendations = document.createElement("p");

    recommendations.textContent =
        riskLevel === "HIGH"
            ? "Do not click links or open attachments. Verify the sender through official channels."
            : riskLevel === "MEDIUM"
                ? "Review suspicious elements carefully and verify the sender before taking action."
                : "No significant risk indicators were recorded. Continue following safe email practices.";

    recommendationsSection.append(recommendationsHeading, recommendations);
    content.appendChild(recommendationsSection);

    modal.classList.add("active");
    modal.setAttribute("aria-hidden", "false");
    document.getElementById("closeDetailsModal").focus();
}

// Render analysis history
function renderAnalysisHistory() {
    const historyTableBody = document.getElementById("historyTableBody");
    const historyCount = document.getElementById("historyCount");

    historyTableBody.replaceChildren();

    if (allAnalysisRecords.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 6;
        cell.textContent = "No matching analysis records found.";

        row.appendChild(cell);
        historyTableBody.appendChild(row);
    } else {
        allAnalysisRecords.forEach(record => {
            const row = document.createElement("tr");

            const dateCell = document.createElement("td");
            const senderCell = document.createElement("td");
            const subjectCell = document.createElement("td");
            const scoreCell = document.createElement("td");
            const riskCell = document.createElement("td");
            const detailsCell = document.createElement("td");

            const date = record.analyzed_at
                ? new Date(record.analyzed_at.replace(" ", "T") + "Z")
                : null;

            dateCell.textContent =
                date && !Number.isNaN(date.getTime())
                    ? date.toLocaleString()
                    : "Unknown";

            senderCell.textContent = record.sender || "Unknown";
            subjectCell.textContent = record.subject || "No subject";
            scoreCell.textContent = `${record.risk_score}/100`;

            const riskBadge = document.createElement("span");
            const riskLevel = (record.risk_level || "UNKNOWN").toLowerCase();

            riskBadge.className = `risk-badge risk-${riskLevel}`;
            riskBadge.textContent = record.risk_level || "UNKNOWN";

            riskCell.appendChild(riskBadge);

            const detailsButton = document.createElement("button");

            detailsButton.type = "button";
            detailsButton.className = "upload-button";
            detailsButton.textContent = "View Details";

            detailsButton.addEventListener("click", () => {
                openAnalysisDetails(record);
            });

            detailsCell.appendChild(detailsButton);

            row.append(
                dateCell,
                senderCell,
                subjectCell,
                scoreCell,
                riskCell,
                detailsCell
            );

            historyTableBody.appendChild(row);
        });
    }

    const start = totalHistoryRecords === 0
        ? 0
        : (currentHistoryPage - 1) * historyPageSize + 1;

    const end = Math.min(
        currentHistoryPage * historyPageSize,
        totalHistoryRecords
    );

    historyCount.textContent =
        `Showing ${start}-${end} of ${totalHistoryRecords} records`;

    renderHistoryPagination();
}


// Render pagination controls
function renderHistoryPagination() {
    const pagination = document.getElementById("historyPagination");

    pagination.replaceChildren();

    const totalPages = Math.ceil(
        totalHistoryRecords / historyPageSize
    );

    if (totalPages <= 1) {
        return;
    }

    function createPageButton(label, page, disabled = false, active = false) {
        const button = document.createElement("button");

        button.type = "button";
        button.textContent = label;
        button.disabled = disabled;
        button.className = active
            ? "pagination-button active"
            : "pagination-button";

        button.addEventListener("click", () => {
            currentHistoryPage = page;
            loadAnalysisHistory();
        });

        pagination.appendChild(button);
    }

    createPageButton(
        "Previous",
        currentHistoryPage - 1,
        currentHistoryPage === 1
    );

    const firstPage = Math.max(1, currentHistoryPage - 2);
    const lastPage = Math.min(totalPages, currentHistoryPage + 2);

    for (let page = firstPage; page <= lastPage; page++) {
        createPageButton(
            String(page),
            page,
            false,
            page === currentHistoryPage
        );
    }

    createPageButton(
        "Next",
        currentHistoryPage + 1,
        currentHistoryPage === totalPages
    );
}


// Search history as the user types
document.getElementById("historySearch")
    .addEventListener("input", () => {
        currentHistoryPage = 1;
        loadAnalysisHistory();
    });


// Filter history by risk level
document.getElementById("riskFilter")
    .addEventListener("change", () => {
        currentHistoryPage = 1;
        loadAnalysisHistory();
    });


// Change the number of records per page
document.getElementById("historyPageSize")
    .addEventListener("change", (event) => {
        historyPageSize = Number(event.target.value);
        currentHistoryPage = 1;
        loadAnalysisHistory();
    });

// Close analysis details modal
const detailsModal = document.getElementById("analysisDetailsModal");
const closeDetailsButton = document.getElementById("closeDetailsModal");

function closeAnalysisDetails() {
    detailsModal.classList.remove("active");
    detailsModal.setAttribute("aria-hidden", "true");
}

closeDetailsButton.addEventListener("click", closeAnalysisDetails);

detailsModal.addEventListener("click", (event) => {
    if (event.target === detailsModal) {
        closeAnalysisDetails();
    }
});

document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && detailsModal.classList.contains("active")) {
        closeAnalysisDetails();
    }
});

// Refresh history when requested
document.getElementById("refreshHistoryButton")
    .addEventListener("click", loadAnalysisHistory);

// Create the results section
let resultsContainer = document.getElementById("resultsContainer");

if (!resultsContainer) {
    resultsContainer = document.createElement("section");
    resultsContainer.id = "resultsContainer";
    resultsContainer.className = "results-container";
    statusMessage.insertAdjacentElement("afterend", resultsContainer);
}

// Friendly descriptions for detected content patterns

const patternDescriptions = {
    "Urgency":
        "Urgency: request for immediate action or response within a limited time.",

    "Account threats":
        "Account threats: warning that an account may be suspended, closed or restricted.",

    "Credential requests":
        "Credential requests: request to verify an account or provide sensitive login information.",

    "Suspicious Offers":
        "Suspicious Offers: unusually attractive offers designed to persuade users to click links or claim gifts.",

    "Prize Scams":
        "Prize Scams: messages claiming that the recipient has won a prize, lottery or competition.",

    "Financial Scams":
        "Financial Scams: requests for payments or fees to receive a supposed prize, reward or refund.",

    "Reward Scams":
        "Reward Scams: fake bonuses, gift cards or rewards used to deceive recipients."
};


// Navigation between application sections
const navigationLinks = document.querySelectorAll(".nav-link[href^='#']");
const pageSections = document.querySelectorAll(".page-section");
const currentPageLabel = document.getElementById("currentPage");

function updateActiveNavigation() {
    const currentHash = window.location.hash || "#dashboard";

    navigationLinks.forEach(link => {
        link.classList.toggle("active", link.getAttribute("href") === currentHash);
    });

    const activeLink = document.querySelector(
        `.nav-link[href="${currentHash}"]`
    );

    if (activeLink && currentPageLabel) {
        const icon = activeLink.querySelector("span");
        const pageName = activeLink.textContent
            .replace(icon ? icon.textContent : "", "")
            .trim();

        currentPageLabel.textContent = pageName.toUpperCase();
    }
}

// Update navigation when a link is clicked
navigationLinks.forEach(link => {
    link.addEventListener("click", () => {
        updateActiveNavigation();
    });
});

// Also update navigation when the URL hash changes
window.addEventListener("hashchange", updateActiveNavigation);

// Set the correct active section when the page loads
updateActiveNavigation();

// Automatically update navigation while scrolling
const navigationObserver = new IntersectionObserver(
    (entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                const sectionId = entry.target.id;

                navigationLinks.forEach(link => {
                    link.classList.toggle(
                        "active",
                        link.getAttribute("href") === `#${sectionId}`
                    );
                });

                const activeLink = document.querySelector(
                    `.nav-link[href="#${sectionId}"]`
                );

                if (activeLink && currentPageLabel) {
                    const icon = activeLink.querySelector("span");

                    const pageName = activeLink.textContent
                        .replace(icon ? icon.textContent : "", "")
                        .trim();

                    currentPageLabel.textContent = pageName.toUpperCase();
                }
            }
        });
    },
    {
        root: null,
        rootMargin: "-25% 0px -65% 0px",
        threshold: 0
    }
);

pageSections.forEach(section => {
    navigationObserver.observe(section);
});


// Generate security recommendations

function generateRecommendations(risk, urls, patterns) {
    const recommendations = [];

    const addRecommendation = (message) => {
        if (!recommendations.includes(message)) {
            recommendations.push(message);
        }
    };

    if (risk.risk_level === "HIGH") {
        addRecommendation(
            "Do not click links or open attachments in this email."
        );
    }

    if (urls.some(item => item.suspicious)) {
        addRecommendation(
            "Avoid visiting suspicious URLs. Access websites directly through their official addresses."
        );
    }

    if (patterns.some(item => item.category === "Urgency")) {
        addRecommendation(
            "Be cautious of messages creating pressure to act immediately. Verify requests before taking action."
        );
    }

    if (patterns.some(item => item.category === "Account threats")) {
        addRecommendation(
            "Do not trust account suspension warnings without verification. Contact the organization through official channels."
        );
    }

    if (patterns.some(item => item.category === "Credential requests")) {
        addRecommendation(
            "Never share passwords or verification codes through email links or untrusted websites."
        );
    }

    if (patterns.some(item => item.category === "Suspicious Offers")) {
        addRecommendation(
            "Be cautious of offers that seem too good to be true. Verify promotions through the company's official website."
        );
    }

    if (patterns.some(item => item.category === "Prize Scams")) {
        addRecommendation(
            "Be suspicious of unexpected prize or lottery notifications. Verify the competition before responding."
        );
    }

    if (patterns.some(item => item.category === "Financial Scams")) {
        addRecommendation(
            "Never pay unexpected fees to claim a prize, reward or refund without independently verifying the request."
        );
    }

    if (patterns.some(item => item.category === "Reward Scams")) {
        addRecommendation(
            "Verify unexpected bonuses, gift cards and rewards directly with the organization through official channels."
        );
    }

    if (risk.risk_level === "LOW") {
        addRecommendation(
            "No suspicious indicators were detected, but always verify the sender before sharing sensitive information."
        );
    }

    if (recommendations.length === 0) {
        addRecommendation(
            "Review the email carefully and verify unexpected requests before taking action."
        );
    }

    return recommendations;
}

// Generate the Risk Breakdown

// Retrieve sender analysis history from the backend
async function fetchSenderHistory(sender) {
    if (!sender) {
        return null;
    }

    try {
        const response = await fetch(
            `${HISTORY_API_URL}?sender=${encodeURIComponent(sender)}`
        );

        if (!response.ok) {
            throw new Error("Could not retrieve sender history.");
        }

        return await response.json();

    } catch (error) {
        console.error("Sender history error:", error);
        return null;
    }
}

function generateRiskBreakdown(risk, indicators) {
    const originalScore = indicators.reduce(
        (total, item) => total + item.points,
        0
    );

    const finalScore = risk.risk_score;

    const breakdownItems = indicators.map(item => {
        const percentage = originalScore > 0
            ? (item.points / originalScore) * 100
            : 0;

        return `
            <div class="risk-breakdown-item">
                <div class="risk-breakdown-header">
                    <span>${item.indicator}</span>
                    <strong>+${item.points} points</strong>
                </div>

                <div class="risk-breakdown-track">
                    <div
                        class="risk-breakdown-fill"
                        style="width: ${percentage}%"
                    ></div>
                </div>
            </div>
        `;
    }).join("");

    return `
        <div class="result-card risk-breakdown">
            <h3>Risk Breakdown</h3>

            <p>
                The following indicators contributed to the detected risk score.
            </p>

            <div class="risk-breakdown-summary">
                <div>
                    <span>Original Score</span>
                    <strong>${originalScore}/100</strong>
                </div>

                <div>
                    <span>Final Score</span>
                    <strong>${finalScore}/100</strong>
                </div>
            </div>

            ${
                indicators.length
                    ? breakdownItems
                    : "<p>No risk contributions detected.</p>"
            }

            ${
                originalScore > 100
                    ? `<p class="risk-breakdown-note">
                        The original score exceeded 100 points.
                        The final score was capped at 100.
                    </p>`
                    : ""
            }
        </div>
    `;
}

// Display analysis results
async function displayResults(result) {
    const risk = result.risk_assessment;
    const email = result.email;
    const urls = result.url_analysis || [];
    const content = result.content_analysis || {};
    const indicators = risk.detected_indicators || [];
    const patterns = content.detected_patterns || [];

    // Remove duplicate content categories for display
const uniquePatterns = [
    ...new Map(
        patterns.map(item => [item.category, item])
    ).values()
];
    // Retrieve sender reputation history
const senderHistory = await fetchSenderHistory(email.sender);

const previousAnalyses = senderHistory
    ? senderHistory.analyses
    : [];

const previousHighAnalyses = previousAnalyses.filter(
    analysis => analysis.risk_level === "HIGH"
).length;

const totalPreviousAnalyses = senderHistory
    ? senderHistory.total_analyses
    : 0;

    const recommendations = generateRecommendations(
        risk,
        urls,
        patterns
    );

    const riskColor =
        risk.risk_level === "HIGH" ? "#ef4444" :
        risk.risk_level === "MEDIUM" ? "#f59e0b" :
        "#22c55e";

    resultsContainer.innerHTML = `
        <h2>Analysis Report</h2>

        <div class="risk-card">
            <h3>Risk Assessment</h3>
            <p class="risk-level" style="color: ${riskColor}">
                ${risk.risk_level} RISK
            </p>
            <p class="risk-score">${risk.risk_score}/100</p>
        </div>

<div class="result-card sender-reputation">
    <h3>Sender Reputation</h3>

    <p>
        <strong>Sender:</strong>
        ${email.sender || "Unknown"}
    </p>

    <p>
        <strong>Previous Analyses:</strong>
        ${totalPreviousAnalyses}
    </p>

    <p>
        <strong>Previous HIGH-risk Analyses:</strong>
        ${previousHighAnalyses}
    </p>

    <p>
        <strong>Reputation Status:</strong>
        ${
            totalPreviousAnalyses === 0
                ? "No previous reports"
                : previousHighAnalyses >= 2
                    ? "Multiple HIGH-risk reports"
                    : previousHighAnalyses === 1
                        ? "Previous HIGH-risk report detected"
                        : "Previous reports found, no HIGH-risk results"
        }
    </p>
</div>


        <div class="result-card">
            <h3>Email Information</h3>
            <p><strong>Sender:</strong> ${email.sender || "Unknown"}</p>
            <p><strong>Recipient:</strong> ${email.recipient || "Unknown"}</p>
            <p><strong>Subject:</strong> ${email.subject || "No subject"}</p>
        </div>

        <div class="result-card">
            <h3>URL Analysis</h3>
            ${
                urls.length
                    ? urls.map(item => `
                        <div class="url-item">
                            <p><strong>URL:</strong> ${item.url}</p>
                            <p><strong>Status:</strong>
                                ${item.suspicious
                                    ? "Suspicious"
                                    : "No indicators detected"}
                            </p>
                            <p><strong>Indicators:</strong>
                                ${item.indicators.length
                                    ? item.indicators.join(", ")
                                    : "None"}
                            </p>
                        </div>
                    `).join("")
                    : "<p>No URLs found.</p>"
            }
        </div>

        <div class="result-card">
            <h3>Content Analysis</h3>
            <p>
                ${content.suspicious
                    ? "Suspicious content detected."
                    : "No suspicious content patterns detected."}
            </p>
            ${
                uniquePatterns.length
                    ? uniquePatterns.map(item => `
                        <p>• ${patternDescriptions[item.category] || item.category}</p>
                    `).join("")
                    : "<p>No suspicious patterns found.</p>"
            }
        </div>

        <div class="result-card">
            <h3>Detected Risk Indicators</h3>
            ${
                indicators.length
                    ? indicators.map(item => `
                        <p>• ${item.indicator} (+${item.points} points)</p>
                    `).join("")
                    : "<p>No risk indicators detected.</p>"
            }
        </div>

        ${generateRiskBreakdown(risk, indicators)}

        <div class="result-card">
            <h3>Security Recommendations</h3>
            ${
                recommendations.map(item => `
                    <p>• ${item}</p>
                `).join("")
            }
        </div>
    `;

    resultsContainer.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

// Send email to the backend
analyzeButton.addEventListener("click", async () => {
    const file = emailFile.files[0];

    if (!file) {
        statusMessage.textContent = "Please select an email file first.";
        return;
    }

    if (!file.name.toLowerCase().endsWith(".eml")) {
        statusMessage.textContent = "Please select a valid .eml file.";
        return;
    }

    const formData = new FormData();
    formData.append("file", file);

    analyzeButton.disabled = true;
    analyzeButton.textContent = "Analyzing...";
    statusMessage.textContent = "Analyzing email. Please wait...";
    resultsContainer.innerHTML = "";

    try {
        const response = await fetch(API_URL, {
            method: "POST",
            body: formData
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.detail || "Analysis failed.");
        }

        console.log("Analysis result:", result);

        statusMessage.textContent =
            `Analysis completed! Risk: ${result.risk_assessment.risk_level} (${result.risk_assessment.risk_score}/100)`;

        displayResults(result);
        await loadDashboardStats();

        currentHistoryPage = 1;
        await loadAnalysisHistory();
        await loadThreatIntelligence();

        // Refresh dashboard statistics every 30 seconds
        setInterval(loadDashboardStats, 30000);

    } catch (error) {
        console.error("Error:", error);

        statusMessage.textContent =
            error.message === "Failed to fetch"
                ? "Could not connect to the API. Check that the backend is running."
                : error.message || "Could not connect to the API.";

    } finally {
        analyzeButton.disabled = false;
        analyzeButton.textContent = "Analyze Email";
    }
});


// Format email addresses for the preview
function formatEmailAddresses(addresses) {
    if (!addresses) {
        return "—";
    }

    const list = Array.isArray(addresses) ? addresses : [addresses];

    return list.map(entry => {
        if (entry.group) {
            const groupName = entry.name || "Group";
            return `${groupName}: ${formatEmailAddresses(entry.group)}`;
        }

        const name = entry.name?.trim();

        if (name && entry.address) {
            return `${name} <${entry.address}>`;
        }

        return entry.address || name || "";
    }).filter(Boolean).join(", ") || "—";
}

// Convert HTML email content into safe plain text
function convertHtmlToPlainText(html) {
    const parser = new DOMParser();
    const documentContent = parser.parseFromString(html, "text/html");

    return (documentContent.body.innerText ||
        documentContent.body.textContent ||
        "").trim();
}

// Display the parsed email
function displayEmailPreview(email) {
    const preview = document.getElementById("emailPreview");
    const previewFrom = document.getElementById("previewFrom");
    const previewTo = document.getElementById("previewTo");
    const previewCc = document.getElementById("previewCc");
    const previewDate = document.getElementById("previewDate");
    const previewSubject = document.getElementById("previewSubject");
    const previewBody = document.getElementById("emailPreviewBody");
    const attachmentsSection = document.getElementById(
        "emailPreviewAttachmentsSection"
    );
    const attachmentsList = document.getElementById(
        "emailPreviewAttachments"
    );

    previewFrom.textContent = formatEmailAddresses(email.from);
    previewTo.textContent = formatEmailAddresses(email.to);
    previewCc.textContent = formatEmailAddresses(email.cc);
    previewDate.textContent = email.date
    ? new Date(email.date).toLocaleString("en-GB", {
        day: "2-digit",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
        timeZone: "UTC"
    }).replace(",", "") + " UTC"
    : "—";
    previewSubject.textContent = email.subject || "(No subject)";

    const body = email.text?.trim() ||
        (email.html ? convertHtmlToPlainText(email.html) : "");

    previewBody.textContent = body || "This email has no readable text body.";

    // Display attachments
    attachmentsList.replaceChildren();

    const attachments = email.attachments || [];

    if (attachments.length > 0) {
        attachments.forEach(attachment => {
            const item = document.createElement("li");

            const filename = attachment.filename || "Unnamed attachment";
            const mimeType = attachment.mimeType || "Unknown file type";
            const content = attachment.content;

            const size = content?.byteLength ?? content?.length ?? 0;
            const sizeLabel = size > 0
                ? ` — ${(size / 1024).toFixed(1)} KB`
                : "";

            item.textContent = `${filename} (${mimeType})${sizeLabel}`;
            attachmentsList.appendChild(item);
        });

        attachmentsSection.hidden = false;
    } else {
        attachmentsSection.hidden = true;
    }

    preview.hidden = false;
}

// Handle email file selection
emailFile.addEventListener("change", async () => {
    const file = emailFile.files[0];

    resultsContainer.innerHTML = "";
    statusMessage.textContent = "";

    const preview = document.getElementById("emailPreview");
    preview.hidden = true;

    if (!file) {
        fileName.textContent = "No file selected";
        return;
    }

    fileName.textContent = file.name;

    if (!file.name.toLowerCase().endsWith(".eml")) {
        statusMessage.textContent = "Please select a valid .eml file.";
        return;
    }

    try {
        statusMessage.textContent = "Reading email preview...";

        const email = await PostalMime.parse(file);

        displayEmailPreview(email);

        statusMessage.textContent = "Email preview loaded successfully.";

    } catch (error) {
        console.error("Email preview error:", error);

        statusMessage.textContent =
            "Could not read this email file. Please check that it is a valid .eml file.";
    }
});

// Load dashboard statistics when the page opens
loadDashboardStats();
loadAnalysisHistory();
loadThreatIntelligence();