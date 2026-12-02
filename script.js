
// =====================================================
// CYBERRISK CALCULATOR
// Vypoctova logika a pouzivatelske rozhranie
// =====================================================

"use strict";

const $ = id => document.getElementById(id);

let lastResults = null;

const OWASP_GROUPS = [
    {
        name: "Faktory aktéra hrozby",
        factors: FRAMEWORKS.owasp.threatAgent
    },
    {
        name: "Faktory zraniteľnosti",
        factors: FRAMEWORKS.owasp.vulnerability
    },
    {
        name: "Faktory technického dopadu",
        factors: FRAMEWORKS.owasp.technicalImpact
    },
    {
        name: "Faktory obchodného dopadu",
        factors: FRAMEWORKS.owasp.businessImpact
    }
];

const ALL_OWASP_FACTORS =
    OWASP_GROUPS.flatMap(group => group.factors);

const RISK_CLASSES = [
    "risk-very-low",
    "risk-low",
    "risk-medium",
    "risk-high",
    "risk-very-high"
];

// =====================================================
// POMOCNE FUNKCIE
// =====================================================

function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function getNumber(id) {

    const field = $(id);

    if (
        !field ||
        field.disabled ||
        field.value.trim() === "" ||
        !field.checkValidity()
    ) {
        throw new Error(
            "Chýbajúca alebo neplatná hodnota: " + id
        );
    }

    const value = Number(field.value);

    if (!Number.isFinite(value)) {

        throw new Error(
            "Neplatná číselná hodnota: " + id
        );
    }

    return value;
}
}

function getMode() {
    return document.querySelector(
        'input[name="mode"]:checked'
    ).value;
}

function formatNumber(value) {
    return Number(value).toLocaleString("sk-SK", {
        maximumFractionDigits: 2
    });
}

function getRiskLevel(score, levels) {
    const result = levels.find(
        item => score >= item.min && score <= item.max
    );

    if (!result) {
        throw new Error("Neplatná hodnota rizika.");
    }

    return result;
}

function weightedAverage(values, weights) {
    if (
        values.length === 0 ||
        values.length !== weights.length ||
        values.some(v => !Number.isFinite(v)) ||
        weights.some(w => !Number.isFinite(w) || w < 0)
    ) {
        throw new Error("Neplatné vstupné hodnoty alebo váhy.");
    }

    const totalWeight = weights.reduce(
        (sum, weight) => sum + weight, 0
    );

    if (totalWeight === 0) {
        throw new Error(
            "Aspoň jeden faktor v hodnotenej skupine musí mať kladnú váhu."
        );
    }

    return values.reduce(
        (sum, value, index) =>
            sum + value * weights[index], 0
    ) / totalWeight;
}

// =====================================================
// GENEROVANIE VSTUPNYCH FORMULAROV
// =====================================================

function createScaleField(factor, scale) {

    const options = scale.map(item => `
        <option value="${item.value}">
            ${item.value} – ${item.label}
        </option>
    `).join("");

    return `
        <div class="form-group"
             id="field-${factor.id}">

            <label for="${factor.id}">
                ${factor.label}
            </label>

            <select id="${factor.id}" required>
                <option value="" selected disabled>
                    Vyberte hodnotu
                </option>
                ${options}
            </select>

            <p class="help-text">
                ${factor.description || ""}
            </p>

            ${factor.contextual ? `
                <p class="help-text">
                    Kontextový atribút podporujúci odborný
                    odhad pravdepodobnosti.
                </p>
            ` : ""}

        </div>
    `;
}

function createOwaspField(factor) {

    const options = factor.options.map(
        ([score, label], index) => `
            <option value="${index}">
                ${score} – ${label}
            </option>
        `
    ).join("");

    return `
        <div class="form-group">

            <label for="${factor.id}">
                ${factor.label}
            </label>

            <select id="${factor.id}" required>
                <option value="" selected disabled>
                    Vyberte hodnotu
                </option>
                ${options}
            </select>

        </div>
    `;
}

function renderFrameworkInputs() {

    $("iso-inputs").innerHTML = `
        <h3>ISO/IEC 27005</h3>

        <p class="help-text">
            Príkladový semikvantitatívny model.
            Pravdepodobnosť a dopad sa hodnotia
            na stupnici od 1 do 5.
        </p>

        <div class="factor-grid">
            ${FRAMEWORKS.iso.factors.map(
                factor => createScaleField(
                    factor,
                    FRAMEWORKS.iso.scale
                )
            ).join("")}
        </div>
    `;

    $("nist-inputs").innerHTML = `
        <h3>NIST SP 800-30</h3>

        <p class="help-text">
            Kontextové atribúty pomáhajú pri odhade
            pravdepodobnosti. Výsledná úroveň rizika
            sa určuje pomocou dvoch matíc.
        </p>

        <div class="factor-grid">
            ${FRAMEWORKS.nist.factors.map(
                factor => createScaleField(
                    factor,
                    FRAMEWORKS.nist.scale
                )
            ).join("")}
        </div>
    `;

    $("owasp-inputs").innerHTML = `
        <h3>OWASP Risk Rating Methodology</h3>

        <p class="help-text">
            Metodika je určená predovšetkým
            na hodnotenie aplikačných bezpečnostných rizík.
        </p>

        <div class="form-group">
            <label for="owasp-impact-type">
                Typ dopadu použitý pri výpočte
            </label>

            <select id="owasp-impact-type">
                <option value="business">
                    Obchodný dopad
                </option>

                <option value="technical">
                    Technický dopad
                </option>
            </select>

            <p class="help-text">
                Ak sú dostupné relevantné obchodné údaje,
                uprednostňuje sa obchodný dopad.
            </p>
        </div>

        ${OWASP_GROUPS.map(group => `
            <div class="factor-group">

                <h4>${group.name}</h4>

                <div class="factor-grid">
                    ${group.factors.map(
                        createOwaspField
                    ).join("")}
                </div>

            </div>
        `).join("")}
    `;

    $("enisa-inputs").innerHTML = `
        <h3>ENISA – cloudový model</h3>

        <p class="help-text">
            Vybraný model hodnotenia rizík
            cloud computingu z roku 2009.
        </p>

        <div class="factor-grid">
            ${FRAMEWORKS.enisa.factors.map(
                factor => createScaleField(
                    factor,
                    FRAMEWORKS.enisa.scale
                )
            ).join("")}
        </div>
    `;

    $("owasp-impact-type").addEventListener(
        "change", updateApplicableFields
    );
}

// =====================================================
// UPLATNITELNOST ATRIBUTOV
// =====================================================

function updateApplicableFields() {

    const source = $("threat-source").value;

    const adversarial =
        source === "external" ||
        source === "internal";

    FRAMEWORKS.nist.factors.forEach(factor => {

        if (factor.adversarialOnly) {

            const field = $(factor.id);

            field.disabled = !adversarial;

            $(`field-${factor.id}`).hidden =
                !adversarial;
        }
    });

    $("owasp-inputs").hidden = !adversarial;

    $("owasp-impact-type").disabled = !adversarial;

    const impactType = $("owasp-impact-type").value;

    ALL_OWASP_FACTORS.forEach(factor => {

        const isTechnical =
            FRAMEWORKS.owasp.technicalImpact.includes(factor);

        const isBusiness =
            FRAMEWORKS.owasp.businessImpact.includes(factor);

        $(factor.id).disabled =
            !adversarial ||
            (isTechnical && impactType !== "technical") ||
            (isBusiness && impactType !== "business");

        $(factor.id).closest(".form-group").hidden =
            $(factor.id).disabled;
    });

    $("owasp-inputs").querySelectorAll(".factor-group")
        .forEach(group => {

            const fields = [...group.querySelectorAll("select")];

            group.hidden = fields.every(
                field => field.disabled
            );
        });

    $("weights-section").hidden =
        getMode() !== "weighted" || !adversarial;
}

// =====================================================
// NASTAVENIE VAH
// =====================================================

function renderWeights() {

    $("weights-inputs").innerHTML = `
        <p class="help-text">
            Vlastné váhy sa v tejto verzii uplatňujú
            na faktory OWASP. Hodnota 1 znamená
            štandardnú váhu, hodnota 0 vylúčenie faktora.
            Ostatné modely zachovávajú referenčný výpočet.
        </p>

        ${OWASP_GROUPS.map(group => `
            <div class="factor-group">

                <h4>${group.name}</h4>

                ${group.factors.map(factor => `
                    <div class="weight-item">

                        <label for="weight-${factor.id}">
                            ${factor.label}
                        </label>

                        <input
                            type="range"
                            id="weight-${factor.id}"
                            min="${APP_CONFIG.weights.min}"
                            max="${APP_CONFIG.weights.max}"
                            step="${APP_CONFIG.weights.step}"
                            value="${APP_CONFIG.weights.default}"
                        >

                        <output
                            class="weight-value"
                            id="output-${factor.id}">
                            1
                        </output>

                    </div>
                `).join("")}

            </div>
        `).join("")}

        <button type="button"
                id="reset-weights"
                class="btn-secondary">
            Obnoviť pôvodné váhy
        </button>
    `;

    ALL_OWASP_FACTORS.forEach(factor => {

        $(`weight-${factor.id}`).addEventListener(
            "input",
            event => {

                $(`output-${factor.id}`).textContent =
                    event.target.value;

                invalidateResults();
            }
        );
    });

    $("reset-weights").addEventListener(
        "click",
        resetWeights
    );
}

function resetWeights() {

    ALL_OWASP_FACTORS.forEach(factor => {

        $(`weight-${factor.id}`).value = 1;

        $(`output-${factor.id}`).textContent = "1";
    });

    invalidateResults();
}

// =====================================================
// VYPOCET ISO/IEC 27005
// =====================================================

function calculateISO() {

    const probability = getNumber("iso-likelihood");

    const impact = getNumber("iso-impact");

    const score =
        FRAMEWORKS.iso.matrix[probability - 1][impact - 1];

    const risk = getRiskLevel(
        score,
        FRAMEWORKS.iso.riskLevels
    );

    return {
        key: "iso",
        name: FRAMEWORKS.iso.name,
        probability,
        impact,
        score,
        maxScore: 25,
        level: risk.level,
        label: risk.label,
        row: probability - 1,
        col: impact - 1,
        comparisonLevel: risk.level,
        explanation:
            `${probability} × ${impact} = ${score}`
    };
}

// =====================================================
// VYPOCET NIST SP 800-30
// =====================================================

function calculateNIST() {

    const initiation = getNumber("nist-initiation");

    const adverse = getNumber("nist-adverse");

    const impact = getNumber("nist-impact");

    const scores = FRAMEWORKS.nist.scores;

    const initiationIndex = scores.indexOf(initiation);

    const adverseIndex = scores.indexOf(adverse);

    const impactIndex = scores.indexOf(impact);

    const likelihoodIndex =
        FRAMEWORKS.nist.likelihoodMatrix
            [initiationIndex][adverseIndex];

    const riskIndex =
        FRAMEWORKS.nist.riskMatrix
            [likelihoodIndex][impactIndex];

    return {
        key: "nist",
        name: FRAMEWORKS.nist.name,
        initiation,
        adverse,
        probability: scores[likelihoodIndex],
        impact,
        score: scores[riskIndex],
        maxScore: 10,
        level: riskIndex,
        label: FRAMEWORKS.nist.riskLevels[riskIndex],
        row: likelihoodIndex,
        col: impactIndex,
        likelihoodRow: initiationIndex,
        likelihoodCol: adverseIndex,
        comparisonLevel: riskIndex,
        explanation:
            `Celková pravdepodobnosť: ${scores[likelihoodIndex]}; dopad: ${impact}`
    };
}

// =====================================================
// VYPOCET OWASP
// =====================================================

function getOwaspScore(factor) {

    const index = getNumber(factor.id);

    return factor.options[index][0];
}

function calculateOwaspAverage(factors, weighted) {

    const values = factors.map(getOwaspScore);

    const weights = factors.map(factor =>
        weighted
            ? getNumber(`weight-${factor.id}`)
            : 1
    );

    return weightedAverage(values, weights);
}

function getOwaspCategory(score) {

    if (score < 3) return 0;

    if (score < 6) return 1;

    return 2;
}

function calculateOWASP() {

    const source = $("threat-source").value;

    if (source !== "external" && source !== "internal") {

        return {
            key: "owasp",
            name: FRAMEWORKS.owasp.name,
            applicable: false,
            explanation:
                "Model aktéra hrozby sa na tento scenár neuplatňuje."
        };
    }

    const weighted = getMode() === "weighted";

    const likelihoodFactors = [
        ...FRAMEWORKS.owasp.threatAgent,
        ...FRAMEWORKS.owasp.vulnerability
    ];

    const probability = calculateOwaspAverage(
        likelihoodFactors,
        weighted
    );

    const impactType = $("owasp-impact-type").value;

    const impactFactors =
        impactType === "business"
            ? FRAMEWORKS.owasp.businessImpact
            : FRAMEWORKS.owasp.technicalImpact;

    const impact = calculateOwaspAverage(
        impactFactors,
        weighted
    );

    const probabilityIndex =
        getOwaspCategory(probability);

    const impactIndex =
        getOwaspCategory(impact);

    const riskIndex =
        FRAMEWORKS.owasp.riskMatrix
            [impactIndex][probabilityIndex];

    return {
        key: "owasp",
        name: FRAMEWORKS.owasp.name,
        applicable: true,
        weighted,
        probability,
        impact,
        impactType,
        level: riskIndex,
        label: FRAMEWORKS.owasp.riskLevels[riskIndex],
        row: impactIndex,
        col: probabilityIndex,
        comparisonLevel: riskIndex,
        explanation:
            `Pravdepodobnosť: ${formatNumber(probability)} / 9; dopad: ${formatNumber(impact)} / 9`
    };
}

// =====================================================
// VYPOCET ENISA
// =====================================================

function calculateENISA() {

    const probability =
        getNumber("enisa-likelihood");

    const impact =
        getNumber("enisa-impact");

    const score =
        FRAMEWORKS.enisa.matrix[impact][probability];

    const risk = getRiskLevel(
        score,
        FRAMEWORKS.enisa.riskLevels
    );

    return {
        key: "enisa",
        name: FRAMEWORKS.enisa.name,
        probability,
        impact,
        score,
        maxScore: 8,
        level: risk.level * 2,
        label: risk.label,
        row: impact,
        col: probability,
        comparisonLevel: risk.level * 2,
        explanation:
            `${probability} + ${impact} = ${score}`
    };
}

// =====================================================
// MAPOVANIE ATRIBUTOV
// =====================================================

function renderMapping() {

    $("mapping-table").innerHTML = `
        <table>

            <thead>
                <tr>
                    <th>Spoločný atribút</th>
                    <th>ISO/IEC 27005</th>
                    <th>NIST SP 800-30</th>
                    <th>OWASP</th>
                    <th>ENISA</th>
                    <th>Typ prepojenia</th>
                </tr>
            </thead>

            <tbody>

                ${ATTRIBUTE_MAPPING.map(item => {

                    const type =
                        APP_CONFIG.mappingTypes[item.type];

                    return `
                        <tr>
                            <td>${item.attribute}</td>
                            <td>${item.iso}</td>
                            <td>${item.nist}</td>
                            <td>${item.owasp}</td>
                            <td>${item.enisa}</td>

                            <td style="color:${type.color}">
                                ${type.label}
                            </td>
                        </tr>
                    `;
                }).join("")}

            </tbody>

        </table>
    `;

    $("mapping-visualization").innerHTML = `
        <h3>Rozdelenie atribútov podľa typu prepojenia</h3>

        ${Object.entries(APP_CONFIG.mappingTypes).map(
            ([key, type]) => {

                const count = ATTRIBUTE_MAPPING.filter(
                    item => item.type === key
                ).length;

                const percent =
                    count / ATTRIBUTE_MAPPING.length * 100;

                return `
                    <div class="chart-row">

                        <div class="chart-label">
                            <span>${type.label}</span>
                            <span>${count}</span>
                        </div>

                        <div class="chart-track">
                            <div class="chart-bar"
                                 style="width:${percent}%;
                                        background:${type.color}">
                            </div>
                        </div>

                    </div>
                `;
            }
        ).join("")}

        <p class="help-text">
            Mapovanie vyjadruje významovú podobnosť
            atribútov, nie ich matematickú ekvivalenciu.
            Hodnoty jednotlivých metodík sa zadávajú
            samostatne.
        </p>
    `;
}

// =====================================================
// ZOBRAZENIE VYSLEDKOV
// =====================================================

function renderResultCard(result) {

    const container = $(`${result.key}-result`);

    if (result.applicable === false) {

        container.innerHTML = `
            <p>Neuplatňuje sa</p>

            <p class="help-text">
                ${result.explanation}
            </p>
        `;

        return;
    }

    const scoreText =
        result.score !== undefined
            ? `${result.score} / ${result.maxScore}`
            : result.label;

    container.innerHTML = `
        <div class="result-score">
            ${scoreText}
        </div>

        <span class="result-level
                     ${RISK_CLASSES[result.level]}">
            ${result.label} riziko
        </span>

        <p class="help-text">
            ${result.explanation}
        </p>

        <p class="help-text">
            ${result.weighted
                ? "Hodnotenie s vlastnými váhami"
                : "Referenčný výpočet"}
        </p>
    `;
}

function renderComparison(results) {

    $("comparison-chart").innerHTML = `

        ${results.map(result => {

            if (result.applicable === false) {

                return `
                    <div class="chart-row">
                        <p>${result.name}: neuplatňuje sa</p>
                    </div>
                `;
            }

            const percent =
                (result.comparisonLevel + 1) / 5 * 100;

            return `
                <div class="chart-row">

                    <div class="chart-label">
                        <span>${result.name}</span>
                        <span>${result.label}</span>
                    </div>

                    <div class="chart-track">

                        <div class="chart-bar"
                             style="width:${percent}%;
                             background:${APP_CONFIG.riskColors[result.level]}">
                        </div>

                    </div>

                </div>
            `;
        }).join("")}

        <p class="help-text">
            Graf zobrazuje orientačné porovnanie
            poradových kategórií rizika.
            Nevyjadruje percentuálnu pravdepodobnosť
            ani matematickú rovnocennosť metodík.
            Pri ENISA sú tri kategórie zobrazené
            na prvej, tretej a piatej pozícii.
        </p>
    `;
}

// =====================================================
// RIZIKOVE MATICE
// =====================================================

function createMatrix(
    title,
    matrix,
    rowLabels,
    colLabels,
    selectedRow,
    selectedCol,
    getLevel,
    getLabel,
    rowTitle,
    colTitle
) {

    return `
        <div class="matrix-card">

            <h3>${title}</h3>

            <p class="help-text">
                Riadky: ${rowTitle}<br>
                Stĺpce: ${colTitle}
            </p>

            <table class="risk-matrix">

                <thead>
                    <tr>
                        <th>—</th>

                        ${colLabels.map(label =>
                            `<th>${label}</th>`
                        ).join("")}
                    </tr>
                </thead>

                <tbody>

                    ${matrix.map((row, rowIndex) => `
                        <tr>

                            <th>${rowLabels[rowIndex]}</th>

                            ${row.map((value, colIndex) => {

                                const selected =
                                    rowIndex === selectedRow &&
                                    colIndex === selectedCol;

                                return `
                                    <td class="
                                        ${RISK_CLASSES[getLevel(value)]}
                                        ${selected ? "matrix-selected" : ""}
                                    ">
                                        ${getLabel(value)}
                                    </td>
                                `;
                            }).join("")}

                        </tr>
                    `).join("")}

                </tbody>

            </table>

            <p class="help-text">
                Biele orámovanie označuje výslednú kombináciu.
            </p>

        </div>
    `;
}

function renderMatrices(results) {

    const iso = results.find(r => r.key === "iso");

    const nist = results.find(r => r.key === "nist");

    const owasp = results.find(r => r.key === "owasp");

    const enisa = results.find(r => r.key === "enisa");

    const nistLabels = FRAMEWORKS.nist.scores;

    const isoMatrix = createMatrix(
        "ISO/IEC 27005",
        FRAMEWORKS.iso.matrix,
        [1, 2, 3, 4, 5],
        [1, 2, 3, 4, 5],
        iso.row,
        iso.col,
        value => getRiskLevel(
            value,
            FRAMEWORKS.iso.riskLevels
        ).level,
        value => value,
        "Pravdepodobnosť",
        "Dopad"
    );

    const nistLikelihoodMatrix = createMatrix(
        "NIST – celková pravdepodobnosť",
        FRAMEWORKS.nist.likelihoodMatrix,
        nistLabels,
        nistLabels,
        nist.likelihoodRow,
        nist.likelihoodCol,
        value => value,
        value => nistLabels[value],
        "Pravdepodobnosť vzniku udalosti",
        "Pravdepodobnosť negatívnych následkov"
    );

    const nistRiskMatrix = createMatrix(
        "NIST – výsledné riziko",
        FRAMEWORKS.nist.riskMatrix,
        nistLabels,
        nistLabels,
        nist.row,
        nist.col,
        value => value,
        value => FRAMEWORKS.nist.riskLevels[value],
        "Celková pravdepodobnosť",
        "Dopad"
    );

    const owaspMatrix =
        owasp.applicable === false
            ? ""
            : createMatrix(
                "OWASP",
                FRAMEWORKS.owasp.riskMatrix,
                ["Nízky", "Stredný", "Vysoký"],
                ["Nízka", "Stredná", "Vysoká"],
                owasp.row,
                owasp.col,
                value => value,
                value => FRAMEWORKS.owasp.riskLevels[value],
                "Dopad",
                "Pravdepodobnosť"
            );

    const enisaMatrix = createMatrix(
        "ENISA – cloudový model",
        FRAMEWORKS.enisa.matrix,
        [0, 1, 2, 3, 4],
        [0, 1, 2, 3, 4],
        enisa.row,
        enisa.col,
        value => getRiskLevel(
            value,
            FRAMEWORKS.enisa.riskLevels
        ).level * 2,
        value => value,
        "Dopad",
        "Pravdepodobnosť"
    );

    $("risk-matrices").innerHTML =
        isoMatrix +
        nistLikelihoodMatrix +
        nistRiskMatrix +
        owaspMatrix +
        enisaMatrix;
}

// =====================================================
// SPRACOVANIE RIZIKOVEHO SCENARA
// =====================================================

function getScenario() {

    return {
        name: $("scenario-name").value.trim(),
        asset: $("asset").value.trim(),
        threatSource: $("threat-source").value,
        threat: $("threat").value.trim(),
        vulnerability: $("vulnerability").value.trim(),
        controls: $("controls").value.trim(),
        description: $("description").value.trim()
    };
}

function getInputSnapshot() {

    return [
        ...$("risk-form").querySelectorAll(
            "input[id], select[id], textarea[id]"
        )
    ]
    .filter(element => !element.disabled)
    .map(element => ({
        id: element.id,
        value: element.value,
        label: element.tagName === "SELECT"
            ? element.selectedOptions[0]?.textContent.trim()
            : undefined
    }));
}

function calculateAll(event) {

    event.preventDefault();

    try {

        const scenario = getScenario();

        if (
            !scenario.name ||
            !scenario.asset ||
            !scenario.threat ||
            !scenario.vulnerability
        ) {
            throw new Error(
                "Vyplňte všetky povinné údaje scenára."
            );
        }

        const results = [
            calculateISO(),
            calculateNIST(),
            calculateOWASP(),
            calculateENISA()
        ];

        lastResults = {
            application: APP_CONFIG.name,
            version: APP_CONFIG.version,
            date: new Date().toISOString(),
            mode: getMode(),
            scenario,
            inputs: getInputSnapshot(),
            results,
            models: Object.values(FRAMEWORKS).map(
                framework => ({
                    name: framework.name,
                    version: framework.version,
                    modelType: framework.modelType,
                    source: framework.source
                })
            )
        };

        $("result-summary").innerHTML = `
            <strong>Hodnotený scenár:</strong>
            ${escapeHTML(scenario.name)}

            <br>

            <strong>Dotknuté aktívum:</strong>
            ${escapeHTML(scenario.asset)}

            <br>

            <strong>Režim hodnotenia:</strong>
            ${getMode() === "weighted"
                ? "Hodnotenie s vlastnými váhami"
                : "Referenčné hodnotenie"}

            <p class="help-text">
                Výsledky vychádzajú zo zadaných odborných
                odhadov. ENISA predstavuje vybraný cloudový
                model a ISO príkladový model aplikácie.
            </p>
        `;

        results.forEach(renderResultCard);

        renderComparison(results);

        renderMatrices(results);

        $("export-results").disabled = false;

        $("results").scrollIntoView({
            behavior: "smooth"
        });

    } catch (error) {

        invalidateResults();

        alert(
            "Hodnotenie sa nepodarilo: " +
            error.message
        );
    }
}

// =====================================================
// EXPORT VYSLEDKOV
// =====================================================

function exportResults() {

    if (!lastResults) return;

    const content = JSON.stringify(
        lastResults,
        null,
        2
    );

    const blob = new Blob(
        [content],
        { type: "application/json;charset=utf-8" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;

    link.download =
        "cyberrisk-hodnotenie-" +
        new Date().toISOString().slice(0, 10) +
        ".json";

    document.body.appendChild(link);

    link.click();

    link.remove();

    setTimeout(
        () => URL.revokeObjectURL(url),
        1000
    );
}

// =====================================================
// RESET A AKTUALIZACIA VYSLEDKOV
// =====================================================

function invalidateResults() {

    lastResults = null;

    ["iso", "nist", "owasp", "enisa"].forEach(
        key => {
            $(`${key}-result`).textContent = "—";
        }
    );

    $("result-summary").textContent =
        "Pre zobrazenie aktuálnych výsledkov vypočítajte riziko.";

    $("comparison-chart").innerHTML = "";

    $("risk-matrices").innerHTML = "";

    $("export-results").disabled = true;
}

function resetForm() {

    setTimeout(() => {

        resetWeights();

        updateApplicableFields();

        invalidateResults();

    }, 0);
}

// =====================================================
// INICIALIZACIA APLIKACIE
// =====================================================

function initializeApplication() {

    renderFrameworkInputs();

    renderWeights();

    renderMapping();

    updateApplicableFields();

    $("risk-form").addEventListener(
        "submit",
        calculateAll
    );

    $("risk-form").addEventListener(
        "reset",
        resetForm
    );

    $("risk-form").addEventListener(
        "input",
        invalidateResults
    );

    $("threat-source").addEventListener(
        "change",
        updateApplicableFields
    );

    document.querySelectorAll(
        'input[name="mode"]'
    ).forEach(input => {

        input.addEventListener(
            "change",
            updateApplicableFields
        );
    });

    $("export-results").addEventListener(
        "click",
        exportResults
    );

    console.log(
        APP_CONFIG.name +
        " – verzia " +
        APP_CONFIG.version
    );
}

document.addEventListener(
    "DOMContentLoaded",
    initializeApplication
);


// =====================================================
// ASISTOVANE MAPOVANIE RIZIKOVYCH ATRIBUTOV
// =====================================================

let pendingMapping = null;

// -----------------------------------------------------
// Kontrola vstupnych atributov
// -----------------------------------------------------

function validateMappingFields(ids) {

    for (const id of ids) {

        const field = $(id);

        if (
            !field ||
            field.disabled ||
            field.value === "" ||
            !field.checkValidity()
        ) {

            const label = document.querySelector(
                `label[for="${id}"]`
            );

            throw new Error(
                "Vyplňte atribút: " +
                (label ? label.textContent.trim() : id)
            );
        }
    }
}

// -----------------------------------------------------
// Nacitanie hodnot zo zdrojovej metodiky
// -----------------------------------------------------

function getMappingSourceResult(source) {

    switch (source) {

        case "iso":

            validateMappingFields([
                "iso-likelihood",
                "iso-impact"
            ]);

            return calculateISO();

        case "nist":

            validateMappingFields([
                "nist-initiation",
                "nist-adverse",
                "nist-impact"
            ]);

            return calculateNIST();

        case "owasp": {

            const threatSource = $("threat-source").value;

            if (
                threatSource !== "external" &&
                threatSource !== "internal"
            ) {
                throw new Error(
                    "OWASP sa v tejto aplikácii " +
                    "na zvolený zdroj hrozby neuplatňuje."
                );
            }

            const impactType =
                $("owasp-impact-type").value;

            const impactFactors =
                impactType === "business"
                    ? FRAMEWORKS.owasp.businessImpact
                    : FRAMEWORKS.owasp.technicalImpact;

            const factors = [
                ...FRAMEWORKS.owasp.threatAgent,
                ...FRAMEWORKS.owasp.vulnerability,
                ...impactFactors
            ];

            validateMappingFields(
                factors.map(factor => factor.id)
            );

            if (getMode() === "weighted") {

                validateMappingFields(
                    factors.map(
                        factor => `weight-${factor.id}`
                    )
                );
            }

            return calculateOWASP();
        }

        case "enisa":

            validateMappingFields([
                "enisa-likelihood",
                "enisa-impact"
            ]);

            return calculateENISA();

        default:

            throw new Error(
                "Neznáma zdrojová metodika."
            );
    }
}

// -----------------------------------------------------
// Nazov cieloveho atributu
// -----------------------------------------------------

function getMappingFieldLabel(id) {

    const label = document.querySelector(
        `label[for="${id}"]`
    );

    const frameworkKey = id.split("-")[0];

    const frameworkName =
        FRAMEWORKS[frameworkKey]?.name ||
        frameworkKey.toUpperCase();

    const fieldName = label
        ? label.textContent.trim()
        : id;

    return `${frameworkName} – ${fieldName}`;
}

// -----------------------------------------------------
// Textova reprezentacia hodnoty atributu
// -----------------------------------------------------

function getMappingValueLabel(id, value) {

    const field = $(id);

    if (!field || value === "") {

        return "Nevyplnené";
    }

    const option = [...field.options].find(
        item => item.value === String(value)
    );

    return option
        ? option.textContent.trim()
        : String(value);
}

// -----------------------------------------------------
// Zrusenie aktualneho navrhu
// -----------------------------------------------------

function clearMappingProposal(
    message = "Zatiaľ nebol vytvorený návrh mapovania."
) {

    pendingMapping = null;

    $("mapping-preview").innerHTML = "";
    $("mapping-preview").hidden = true;

    $("mapping-notes").innerHTML = "";
    $("mapping-notes").hidden = true;

    $("apply-mapping").disabled = true;
    $("clear-mapping").disabled = true;

    $("mapping-status").textContent = message;
}

// -----------------------------------------------------
// Zobrazenie navrhovanych hodnot
// -----------------------------------------------------

function renderMappingProposal(proposal) {

    const entries = Object.entries(proposal.values);

    $("mapping-preview").innerHTML = `

        <h3>Navrhované hodnoty atribútov</h3>

        <p class="help-text">
            Zdrojová metodika:
            ${escapeHTML(
                FRAMEWORKS[proposal.source].name
            )}
        </p>

        <div class="table-wrapper">

            <table class="mapping-preview-table">

                <thead>
                    <tr>
                        <th>Cieľový atribút</th>
                        <th>Pôvodná hodnota</th>
                        <th>Navrhovaná hodnota</th>
                        <th>Zmena</th>
                    </tr>
                </thead>

                <tbody>

                    ${entries.map(([id, value]) => {

                        const field = $(id);

                        const currentValue =
                            field ? field.value : "";

                        const changed =
                            currentValue !== String(value);

                        return `

                            <tr>

                                <td>
                                    ${escapeHTML(
                                        getMappingFieldLabel(id)
                                    )}
                                </td>

                                <td>
                                    ${escapeHTML(
                                        getMappingValueLabel(
                                            id,
                                            currentValue
                                        )
                                    )}
                                </td>

                                <td>
                                    <strong>
                                        ${escapeHTML(
                                            getMappingValueLabel(
                                                id,
                                                value
                                            )
                                        )}
                                    </strong>
                                </td>

                                <td>
                                    ${changed
                                        ? "Navrhovaná zmena"
                                        : "Bez zmeny"}
                                </td>

                            </tr>

                        `;

                    }).join("")}

                </tbody>

            </table>

        </div>

    `;

    $("mapping-preview").hidden = false;

    $("mapping-notes").innerHTML = `

        <div class="mapping-warning">

            <h4>Metodické poznámky</h4>

            <ul>

                ${proposal.notes.map(note => `
                    <li>${escapeHTML(note)}</li>
                `).join("")}

            </ul>

        </div>

    `;

    $("mapping-notes").hidden = false;

    $("mapping-status").textContent =
        "Návrh obsahuje " +
        entries.length +
        " odporúčaných hodnôt. " +
        "Pred použitím ich skontrolujte.";

    $("apply-mapping").disabled =
        entries.length === 0;

    $("clear-mapping").disabled = false;
}

// -----------------------------------------------------
// Vytvorenie navrhu mapovania
// -----------------------------------------------------

function generateMappingProposal() {

    clearMappingProposal();

    try {

        const source = $("mapping-source").value;

        const result = getMappingSourceResult(source);

        const proposal = ASSISTED_MAPPING.suggest({

            from: source,

            likelihood: result.probability,

            impact: result.impact,

            impactType: result.impactType

        });

        // Technicky dopad OWASP nie je automaticky
        // ekvivalentny celkovemu dopadu ISO alebo NIST.

        if (
            source === "owasp" &&
            result.impactType === "technical"
        ) {

            delete proposal.values["iso-impact"];
            delete proposal.values["nist-impact"];

            proposal.notes.push(
                "Technický dopad OWASP sa automaticky " +
                "neprenáša na celkový dopad ISO a NIST. " +
                "Tieto atribúty posúďte samostatne."
            );
        }

        // Kontrola dostupnosti cielovych atributov

        for (
            const [id, value]
            of Object.entries(proposal.values)
        ) {

            const field = $(id);

            const valid =
                field &&
                !field.disabled &&
                [...field.options].some(
                    option =>
                        option.value === String(value)
                );

            if (!valid) {

                throw new Error(
                    "Neplatná cieľová hodnota: " + id
                );
            }
        }

        pendingMapping = proposal;

        renderMappingProposal(proposal);

    } catch (error) {

        clearMappingProposal(
            "Návrh sa nepodarilo vytvoriť: " +
            error.message
        );
    }
}

// -----------------------------------------------------
// Pouzitie navrhovanych hodnot
// -----------------------------------------------------

function applyMappingProposal() {

    if (!pendingMapping) return;

    const entries =
        Object.entries(pendingMapping.values);

    // Najskor overime vsetky cielove polia,
    // aby nedoslo k ciastocnemu prepisaniu formulara.

    for (const [id, value] of entries) {

        const field = $(id);

        if (
            !field ||
            field.disabled ||
            ![...field.options].some(
                option => option.value === String(value)
            )
        ) {

            clearMappingProposal(
                "Návrh už nie je aktuálny. " +
                "Vytvorte nový návrh mapovania."
            );

            return;
        }
    }

    let changedCount = 0;

    for (const [id, value] of entries) {

        const field = $(id);

        if (field.value !== String(value)) {

            field.value = String(value);

            changedCount++;
        }
    }

    invalidateResults();

    clearMappingProposal(
        "Mapovanie bolo použité. " +
        "Počet zmenených atribútov: " +
        changedCount +
        ". Skontrolujte hodnoty a doplňte " +
        "zostávajúce povinné atribúty."
    );
}

// -----------------------------------------------------
// Inicializacia asistovaneho mapovania
// -----------------------------------------------------

function initializeAssistedMapping() {

    $("suggest-mapping").addEventListener(
        "click",
        generateMappingProposal
    );

    $("apply-mapping").addEventListener(
        "click",
        applyMappingProposal
    );

    $("clear-mapping").addEventListener(
        "click",
        () => clearMappingProposal(
            "Návrh mapovania bol zrušený."
        )
    );

    // Zmena vstupov zrusi neaktualny navrh.

    function handleMappingInputChange(event) {

        if (!pendingMapping) return;

        if (
            event.target.matches(
                "input, select, textarea"
            )
        ) {

            clearMappingProposal(
                "Vstupné údaje boli zmenené. " +
                "Vytvorte nový návrh mapovania."
            );
        }
    }

    $("risk-form").addEventListener(
        "input",
        handleMappingInputChange
    );

    $("risk-form").addEventListener(
        "change",
        handleMappingInputChange
    );

    $("risk-form").addEventListener(
        "reset",
        () => clearMappingProposal()
    );

    $("reset-weights").addEventListener(
        "click",
        () => clearMappingProposal(
            "Váhy boli obnovené. " +
            "Vytvorte nový návrh mapovania."
        )
    );

    clearMappingProposal();
}

document.addEventListener(
    "DOMContentLoaded",
    initializeAssistedMapping
);
