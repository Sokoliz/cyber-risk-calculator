
// =====================================================
// CYBERRISK CALCULATOR
// Definicie hodnotiacich ramcov
// =====================================================

"use strict";

const FRAMEWORKS = {

    // =================================================
    // ISO/IEC 27005:2022
    // Prikladovy model navrhnuty pre aplikaciu
    // =================================================

    iso: {
        name: "ISO/IEC 27005",
        version: "2022",
        color: "#60a5fa",

        source: "https://www.iso.org/standard/80585.html",

        description:
            "Príkladový semikvantitatívny model hodnotenia rizík.",

        modelType: "Príkladový model aplikácie",

        scale: [
            { value: 1, label: "Veľmi nízka" },
            { value: 2, label: "Nízka" },
            { value: 3, label: "Stredná" },
            { value: 4, label: "Vysoká" },
            { value: 5, label: "Veľmi vysoká" }
        ],

        // R = pravdepodobnost * dopad
        // Riadky: pravdepodobnost 1 az 5
        // Stlpce: dopad 1 az 5

        matrix: [
            [1, 2, 3, 4, 5],
            [2, 4, 6, 8, 10],
            [3, 6, 9, 12, 15],
            [4, 8, 12, 16, 20],
            [5, 10, 15, 20, 25]
        ],

        // Vlastne hranice prikladoveho modelu

        riskLevels: [
            { min: 1, max: 4, label: "Veľmi nízke", level: 0 },
            { min: 5, max: 8, label: "Nízke", level: 1 },
            { min: 9, max: 12, label: "Stredné", level: 2 },
            { min: 13, max: 19, label: "Vysoké", level: 3 },
            { min: 20, max: 25, label: "Veľmi vysoké", level: 4 }
        ],

        factors: [
            {
                id: "iso-likelihood",
                label: "Pravdepodobnosť vzniku rizika",
                description:
                    "Odhad pravdepodobnosti realizácie rizikového scenára."
            },
            {
                id: "iso-impact",
                label: "Závažnosť následkov",
                description:
                    "Odhad následkov realizácie rizikového scenára."
            }
        ]
    },

    // =================================================
    // NIST SP 800-30 REVISION 1
    // Prilohy G, H a I
    // =================================================

    nist: {
        name: "NIST SP 800-30",
        version: "Revision 1, 2012",
        color: "#a78bfa",

        source:
            "https://doi.org/10.6028/NIST.SP.800-30r1",

        description:
            "Hodnotenie rizík informačných systémov pomocou dvoch nadväzujúcich matíc.",

        modelType: "Príkladové matice NIST",

        scale: [
            { value: 0, label: "Veľmi nízka" },
            { value: 2, label: "Nízka" },
            { value: 5, label: "Stredná" },
            { value: 8, label: "Vysoká" },
            { value: 10, label: "Veľmi vysoká" }
        ],

        scores: [0, 2, 5, 8, 10],

        // Tabulka G-5: celkova pravdepodobnost
        // Riadky: pravdepodobnost vzniku udalosti
        // Stlpce: pravdepodobnost negativnych nasledkov
        // Poradie oboch osi: od najnizsej po najvyssiu

        likelihoodMatrix: [
            [0, 0, 1, 1, 1],
            [0, 1, 1, 2, 2],
            [1, 1, 2, 2, 3],
            [1, 2, 2, 3, 4],
            [1, 2, 3, 4, 4]
        ],

        // Tabulka I-2: vysledna uroven rizika
        // Riadky: celkova pravdepodobnost
        // Stlpce: zavaznost dopadu

        riskMatrix: [
            [0, 0, 0, 1, 1],
            [0, 1, 1, 1, 2],
            [0, 1, 2, 2, 3],
            [0, 1, 2, 3, 4],
            [0, 1, 2, 3, 4]
        ],

        riskLevels: [
            "Veľmi nízke",
            "Nízke",
            "Stredné",
            "Vysoké",
            "Veľmi vysoké"
        ],

        factors: [
            {
                id: "nist-capability",
                label: "Schopnosť útočníka",
                description:
                    "Odborné znalosti, zdroje a schopnosti útočníka.",
                contextual: true,
                adversarialOnly: true
            },
            {
                id: "nist-intent",
                label: "Zámer útočníka",
                description:
                    "Zámer uskutočniť škodlivú činnosť.",
                contextual: true,
                adversarialOnly: true
            },
            {
                id: "nist-targeting",
                label: "Zameranie útočníka",
                description:
                    "Miera orientácie útočníka na konkrétny cieľ.",
                contextual: true,
                adversarialOnly: true
            },
            {
                id: "nist-vulnerability",
                label: "Závažnosť zraniteľnosti",
                description:
                    "Závažnosť identifikovanej bezpečnostnej slabiny.",
                contextual: true
            },
            {
                id: "nist-initiation",
                label: "Pravdepodobnosť vzniku udalosti",
                description:
                    "Pravdepodobnosť iniciovania alebo výskytu hrozby."
            },
            {
                id: "nist-adverse",
                label: "Pravdepodobnosť negatívnych následkov",
                description:
                    "Pravdepodobnosť, že vzniknutá udalosť spôsobí negatívne následky."
            },
            {
                id: "nist-impact",
                label: "Závažnosť dopadu",
                description:
                    "Závažnosť následkov pre organizáciu a jej aktíva."
            }
        ]
    },

    // =================================================
    // OWASP RISK RATING METHODOLOGY
    // =================================================

    owasp: {
        name: "OWASP Risk Rating Methodology",
        color: "#fb923c",

        source:
            "https://owasp.org/www-community/OWASP_Risk_Rating_Methodology",

        description:
            "Hodnotenie rizika na základe faktorov aktéra hrozby, zraniteľnosti a dopadu.",

        modelType: "Referenčný model OWASP",

        // Riadky: dopad od nizkeho po vysoky
        // Stlpce: pravdepodobnost od nizkej po vysoku
        // Hodnoty: indexy vyslednych kategorii 0 az 4

        riskMatrix: [
            [0, 1, 2],
            [1, 2, 3],
            [2, 3, 4]
        ],

        riskLevels: [
            "Informačné",
            "Nízke",
            "Stredné",
            "Vysoké",
            "Kritické"
        ],

        // FAKTORY AKTERA HROZBY

        threatAgent: [
            {
                id: "owasp-skill",
                label: "Úroveň schopností útočníka",
                options: [
                    [1, "Bez technických znalostí"],
                    [3, "Základné technické znalosti"],
                    [5, "Pokročilý používateľ"],
                    [6, "Znalosti sietí a programovania"],
                    [9, "Znalosti penetračného testovania"]
                ]
            },
            {
                id: "owasp-motive",
                label: "Motivácia útočníka",
                options: [
                    [1, "Malá alebo žiadna odmena"],
                    [4, "Možná odmena"],
                    [9, "Vysoká odmena"]
                ]
            },
            {
                id: "owasp-opportunity",
                label: "Príležitosť na útok",
                options: [
                    [0, "Potrebný úplný prístup alebo nákladné zdroje"],
                    [4, "Potrebný špeciálny prístup alebo zdroje"],
                    [7, "Potrebný čiastočný prístup alebo zdroje"],
                    [9, "Nie sú potrebné osobitné zdroje ani prístup"]
                ]
            },
            {
                id: "owasp-size",
                label: "Veľkosť skupiny útočníkov",
                options: [
                    [2, "Vývojári"],
                    [2, "Správcovia systémov"],
                    [4, "Používatelia intranetu"],
                    [5, "Obchodní partneri"],
                    [6, "Autentifikovaní používatelia"],
                    [9, "Anonymní používatelia internetu"]
                ]
            }
        ],

        // FAKTORY ZRANITELNOSTI

        vulnerability: [
            {
                id: "owasp-discovery",
                label: "Jednoduchosť odhalenia zraniteľnosti",
                options: [
                    [1, "Prakticky nemožné"],
                    [3, "Náročné"],
                    [7, "Jednoduché"],
                    [9, "Dostupné automatizované nástroje"]
                ]
            },
            {
                id: "owasp-exploit",
                label: "Jednoduchosť zneužitia zraniteľnosti",
                options: [
                    [1, "Teoretické zneužitie"],
                    [3, "Náročné zneužitie"],
                    [5, "Jednoduché zneužitie"],
                    [9, "Dostupné automatizované nástroje"]
                ]
            },
            {
                id: "owasp-awareness",
                label: "Známosť zraniteľnosti",
                options: [
                    [1, "Neznáma"],
                    [4, "Skrytá"],
                    [6, "Zjavná"],
                    [9, "Verejne známa"]
                ]
            },
            {
                id: "owasp-detection",
                label: "Možnosť odhalenia útoku",
                options: [
                    [1, "Aktívna detekcia v aplikácii"],
                    [3, "Zaznamenávanie a kontrola udalostí"],
                    [8, "Zaznamenávanie bez kontroly"],
                    [9, "Bez zaznamenávania udalostí"]
                ]
            }
        ],

        // FAKTORY TECHNICKEHO DOPADU

        technicalImpact: [
            {
                id: "owasp-confidentiality",
                label: "Narušenie dôvernosti",
                options: [
                    [2, "Malý únik necitlivých údajov"],
                    [6, "Malý únik kritických údajov"],
                    [6, "Rozsiahly únik necitlivých údajov"],
                    [7, "Rozsiahly únik kritických údajov"],
                    [9, "Únik všetkých údajov"]
                ]
            },
            {
                id: "owasp-integrity",
                label: "Narušenie integrity",
                options: [
                    [1, "Malý rozsah mierne poškodených údajov"],
                    [3, "Malý rozsah vážne poškodených údajov"],
                    [5, "Rozsiahle mierne poškodenie údajov"],
                    [7, "Rozsiahle vážne poškodenie údajov"],
                    [9, "Úplné poškodenie všetkých údajov"]
                ]
            },
            {
                id: "owasp-availability",
                label: "Narušenie dostupnosti",
                options: [
                    [1, "Minimálny výpadok sekundárnych služieb"],
                    [5, "Minimálny výpadok primárnych služieb"],
                    [5, "Rozsiahly výpadok sekundárnych služieb"],
                    [7, "Rozsiahly výpadok primárnych služieb"],
                    [9, "Úplný výpadok všetkých služieb"]
                ]
            },
            {
                id: "owasp-accountability",
                label: "Strata zodpovednosti a dohľadateľnosti",
                options: [
                    [1, "Činnosť je plne priraditeľná"],
                    [7, "Činnosť je potenciálne priraditeľná"],
                    [9, "Útočník je úplne anonymný"]
                ]
            }
        ],

        // FAKTORY OBCHODNEHO DOPADU

        businessImpact: [
            {
                id: "owasp-financial",
                label: "Finančné škody",
                options: [
                    [1, "Škody nižšie ako náklady na nápravu"],
                    [3, "Menší vplyv na ročný zisk"],
                    [7, "Významný vplyv na ročný zisk"],
                    [9, "Bankrot organizácie"]
                ]
            },
            {
                id: "owasp-reputation",
                label: "Poškodenie reputácie",
                options: [
                    [1, "Minimálne poškodenie"],
                    [4, "Strata významných zákazníkov"],
                    [5, "Strata dobrej povesti"],
                    [9, "Poškodenie značky"]
                ]
            },
            {
                id: "owasp-compliance",
                label: "Porušenie predpisov",
                options: [
                    [2, "Menšie porušenie predpisov"],
                    [5, "Jednoznačné porušenie predpisov"],
                    [7, "Výrazné medializované porušenie predpisov"]
                ]
            },
            {
                id: "owasp-privacy",
                label: "Narušenie súkromia",
                options: [
                    [3, "Dotknutá jedna osoba"],
                    [5, "Dotknuté stovky osôb"],
                    [7, "Dotknuté tisíce osôb"],
                    [9, "Dotknuté milióny osôb"]
                ]
            }
        ]
    },

    // =================================================
    // ENISA - CLOUD COMPUTING RISK ASSESSMENT
    // 2009
    // =================================================

    enisa: {
        name: "ENISA",
        version: "Cloud Computing Risk Assessment, 2009",
        color: "#34d399",

        source:
            "https://www.enisa.europa.eu/publications/cloud-computing-risk-assessment",

        description:
            "Vybraný model hodnotenia rizík cloud computingu.",

        modelType: "Referenčný cloudový model ENISA",

        scale: [
            { value: 0, label: "Veľmi nízka" },
            { value: 1, label: "Nízka" },
            { value: 2, label: "Stredná" },
            { value: 3, label: "Vysoká" },
            { value: 4, label: "Veľmi vysoká" }
        ],

        // R = pravdepodobnost + dopad
        // Riadky: dopad
        // Stlpce: pravdepodobnost

        matrix: [
            [0, 1, 2, 3, 4],
            [1, 2, 3, 4, 5],
            [2, 3, 4, 5, 6],
            [3, 4, 5, 6, 7],
            [4, 5, 6, 7, 8]
        ],

        riskLevels: [
            { min: 0, max: 2, label: "Nízke", level: 0 },
            { min: 3, max: 5, label: "Stredné", level: 1 },
            { min: 6, max: 8, label: "Vysoké", level: 2 }
        ],

        factors: [
            {
                id: "enisa-likelihood",
                label: "Pravdepodobnosť incidentu",
                description:
                    "Pravdepodobnosť realizácie incidentného scenára."
            },
            {
                id: "enisa-impact",
                label: "Obchodný dopad",
                description:
                    "Závažnosť negatívnych následkov pre organizáciu."
            }
        ]
    }
};


// =====================================================
// MAPOVANIE RIZIKOVYCH ATRIBUTOV
// Konceptualne mapovanie, nie matematicka ekvivalencia
// =====================================================

const ATTRIBUTE_MAPPING = [

    {
        attribute: "Aktívum",
        iso: "Aktívum",
        nist: "Dotknuté aktíva",
        owasp: "Kontext dopadu",
        enisa: "Dotknuté aktíva",
        type: "partial"
    },

    {
        attribute: "Zdroj hrozby",
        iso: "Zdroj rizika",
        nist: "Zdroj hrozby",
        owasp: "Aktér hrozby",
        enisa: "Zdroj hrozby",
        type: "partial"
    },

    {
        attribute: "Hrozba alebo scenár",
        iso: "Rizikový scenár",
        nist: "Udalosť hrozby",
        owasp: "Scenár útoku",
        enisa: "Incidentný scenár",
        type: "common"
    },

    {
        attribute: "Schopnosť útočníka",
        iso: "Kontext hrozby",
        nist: "Schopnosť zdroja hrozby",
        owasp: "Úroveň schopností útočníka",
        enisa: "Kontext hrozby",
        type: "partial"
    },

    {
        attribute: "Motivácia útočníka",
        iso: "Kontext hrozby",
        nist: "Zámer útočníka",
        owasp: "Motivácia útočníka",
        enisa: "Kontext hrozby",
        type: "partial"
    },

    {
        attribute: "Zameranie útočníka",
        iso: "Kontext hrozby",
        nist: "Zameranie na konkrétny cieľ",
        owasp: "Bez priameho ekvivalentu",
        enisa: "Kontext hrozby",
        type: "specific"
    },

    {
        attribute: "Zraniteľnosť",
        iso: "Zraniteľnosť",
        nist: "Zraniteľnosť",
        owasp: "Faktory zraniteľnosti",
        enisa: "Zraniteľnosť",
        type: "common"
    },

    {
        attribute: "Pravdepodobnosť",
        iso: "Pravdepodobnosť",
        nist: "Celková pravdepodobnosť",
        owasp: "Priemer ôsmich faktorov",
        enisa: "Pravdepodobnosť incidentu",
        type: "partial"
    },

    {
        attribute: "Dopad",
        iso: "Následky rizika",
        nist: "Závažnosť dopadu",
        owasp: "Technický alebo obchodný dopad",
        enisa: "Obchodný dopad",
        type: "partial"
    },

    {
        attribute: "Bezpečnostné opatrenia",
        iso: "Bezpečnostné opatrenia",
        nist: "Bezpečnostné opatrenia",
        owasp: "Kontext hodnotenia a nápravy",
        enisa: "Bezpečnostné opatrenia",
        type: "partial"
    },

    {
        attribute: "Výsledné riziko",
        iso: "Úroveň rizika",
        nist: "Úroveň rizika",
        owasp: "Celková závažnosť rizika",
        enisa: "Úroveň rizika",
        type: "partial"
    }
];


// =====================================================
// SPOLOCNE NASTAVENIA APLIKACIE
// =====================================================

const APP_CONFIG = {

    name: "CyberRisk Calculator",

    version: "0.1.0",

    language: "sk",

    defaultMode: "reference",

    weights: {
        min: 0,
        max: 5,
        step: 0.1,
        default: 1
    },

    comparison: {
        ordinalOnly: true,
        description:
            "Porovnanie poradových úrovní rizika. Nejde o matematickú ekvivalenciu jednotlivých metodík."
    },

    mappingTypes: {
        common: {
            label: "Spoločný atribút",
            color: "#34d399"
        },
        partial: {
            label: "Čiastočne porovnateľný atribút",
            color: "#fbbf24"
        },
        specific: {
            label: "Špecifický atribút",
            color: "#fb7185"
        }
    },

    riskColors: [
        "#15803d",
        "#65a30d",
        "#eab308",
        "#f97316",
        "#dc2626"
    ]
};

// =====================================================
// CYBERRISK CALCULATOR
// ASISTOVANE MAPOVANIE ATRIBUTOV
// =====================================================

// Autorske pravidla mapovania.
// Nejde o normativne ani matematicky ekvivalentne prevody.

const ASSISTED_MAPPING = (() => {

    const scales = {
        iso: [1, 2, 3, 4, 5],
        nist: [0, 2, 5, 8, 10],
        enisa: [0, 1, 2, 3, 4]
    };

    // Prevod medzi patstupnovymi skalami

    function convert(value, from, to) {

        if (
            !Object.hasOwn(scales, from) ||
            !Object.hasOwn(scales, to)
        ) {
            throw new Error("Neznáma hodnotiaca škála.");
        }

        const index = scales[from].indexOf(value);

        if (index < 0) {
            throw new Error("Neplatná hodnota škály.");
        }

        return scales[to][index];
    }

    // Prevod troch kategorii OWASP
    // na patstupnovu skalu ISO

    function ordinalFromOwasp(score) {

        if (
            !Number.isFinite(score) ||
            score < 0 ||
            score > 9
        ) {
            throw new Error("Neplatné skóre OWASP.");
        }

        if (score < 3) return 2;

        if (score < 6) return 3;

        return 4;
    }

    // Generovanie odporucanych hodnot

    function suggest({
        from,
        likelihood,
        impact,
        impactType
    }) {

        const values = {};
        const notes = [];

        const p = from === "owasp"
            ? ordinalFromOwasp(likelihood)
            : convert(likelihood, from, "iso");

        const d = from === "owasp"
            ? ordinalFromOwasp(impact)
            : convert(impact, from, "iso");

        // ISO/IEC 27005

        if (from !== "iso") {

            values["iso-likelihood"] = p;

            values["iso-impact"] = d;
        }

        // NIST SP 800-30

        if (from !== "nist") {

            values["nist-impact"] =
                convert(d, "iso", "nist");
        }

        // ENISA - cloudovy model

        if (from !== "enisa") {

            values["enisa-likelihood"] =
                convert(p, "iso", "enisa");

            if (
                from !== "owasp" ||
                impactType === "business"
            ) {

                values["enisa-impact"] =
                    convert(d, "iso", "enisa");

            } else {

                notes.push(
                    "Technický dopad OWASP nemožno " +
                    "priamo preniesť na obchodný dopad ENISA."
                );
            }
        }

        // Metodicke upozornenia

        notes.push(
            "Ide o autorské poradové odporúčania. " +
            "Používateľ musí navrhnuté hodnoty potvrdiť."
        );

        notes.push(
            "Dve zložky pravdepodobnosti NIST " +
            "a čiastkové faktory OWASP " +
            "sa zadávajú samostatne."
        );

        return {
            values,
            notes,
            source: from,
            status: "suggested"
        };
    }

    return {
        convert,
        ordinalFromOwasp,
        suggest
    };

})();
