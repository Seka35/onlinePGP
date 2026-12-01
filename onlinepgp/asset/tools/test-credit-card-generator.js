/**
 * Test credit card numbers for QA, checkout demos, and Stripe-style fixtures.
 * Numbers use public IIN prefixes and a valid Luhn check digit. They are not
 * real payment cards and cannot be used for purchases.
 */
(function (root) {
    "use strict";

    function bytes(n) {
        var buf = new Uint8Array(n);
        (root.crypto || window.crypto).getRandomValues(buf);
        return buf;
    }
    function randInt(min, max) {
        var span = max - min + 1;
        var buf = bytes(4);
        var v = ((buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3]) >>> 0;
        return min + (v % span);
    }
    function digits(n, width) {
        var s = String(n);
        while (s.length < width) s = "0" + s;
        return s;
    }
    function luhnCheckDigit(body) {
        var sum = 0;
        var alt = true;
        for (var i = body.length - 1; i >= 0; i -= 1) {
            var d = body.charCodeAt(i) - 48;
            if (alt) {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            alt = !alt;
        }
        return String((10 - (sum % 10)) % 10);
    }
    function luhnOk(num) {
        return /^\d+$/.test(num) && num.length >= 2 && luhnCheckDigit(num.slice(0, -1)) === num.slice(-1);
    }
    function groupNumber(num) {
        if (num.length === 15) return num.slice(0, 4) + " " + num.slice(4, 10) + " " + num.slice(10);
        if (num.length === 14) return num.slice(0, 4) + " " + num.slice(4, 10) + " " + num.slice(10);
        return num.replace(/(\d{4})(?=\d)/g, "$1 ").trim();
    }

    var NETWORKS = {
        visa: { id: "visa", name: "Visa", lengths: [16], cvv: 3, logo: "VISA" },
        mastercard: { id: "mastercard", name: "Mastercard", lengths: [16], cvv: 3, logo: "MC" },
        amex: { id: "amex", name: "American Express", lengths: [15], cvv: 4, logo: "AMEX" },
        discover: { id: "discover", name: "Discover", lengths: [16], cvv: 3, logo: "DISC" },
        jcb: { id: "jcb", name: "JCB", lengths: [16], cvv: 3, logo: "JCB" },
        diners: { id: "diners", name: "Diners Club", lengths: [14, 16], cvv: 3, logo: "DINERS" },
        unionpay: { id: "unionpay", name: "UnionPay", lengths: [16], cvv: 3, logo: "UP" }
    };

    function prefixFor(id) {
        if (id === "visa") return "4" + digits(randInt(0, 99999), 5);
        if (id === "mastercard") {
            if (randInt(0, 1) === 0) return String(randInt(51, 55));
            return String(randInt(2221, 2720));
        }
        if (id === "amex") return pick(["34", "37"]);
        if (id === "discover") {
            var r = randInt(0, 2);
            if (r === 0) return "6011";
            if (r === 1) return "65";
            return String(randInt(644, 649));
        }
        if (id === "jcb") return String(randInt(3528, 3589));
        if (id === "diners") return pick(["36", "38"]);
        if (id === "unionpay") return "62";
        return "4";
    }
    function pick(arr) { return arr[randInt(0, arr.length - 1)]; }

    function detect(num) {
        if (/^4\d{12,18}$/.test(num)) return "visa";
        if (/^5[1-5]\d{14}$/.test(num)) return "mastercard";
        if (/^2\d{15}$/.test(num)) {
            var bin = parseInt(num.slice(0, 4), 10);
            if (bin >= 2221 && bin <= 2720) return "mastercard";
        }
        if (/^3[47]\d{13}$/.test(num)) return "amex";
        if (/^(6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(num)) return "discover";
        if (/^35(2[89]|[3-8]\d)\d{12}$/.test(num)) return "jcb";
        if (/^3[68]\d{12,14}$/.test(num)) return "diners";
        if (/^62\d{14}$/.test(num)) return "unionpay";
        return null;
    }

    function futureExpiry() {
        var now = new Date();
        var month = randInt(1, 12);
        var year = now.getFullYear() + randInt(1, 5);
        return { month: digits(month, 2), year: String(year), shortYear: String(year).slice(2) };
    }

    var TEST_NAMES = ["JANE TESTHOLDER", "ALEX RIVERS", "SAM LEE", "MORGAN BLAKE", "CASEY QUINN"];

    function generateCard(networkId) {
        var net = NETWORKS[networkId] || NETWORKS.visa;
        var length = pick(net.lengths);
        var prefix = prefixFor(net.id);
        if (prefix.length > length - 1) prefix = prefix.slice(0, length - 1);
        var remain = length - 1 - prefix.length;
        var body = prefix + (remain > 0 ? digits(randInt(0, Math.pow(10, remain) - 1), remain) : "");
        var number = body + luhnCheckDigit(body);
        var exp = futureExpiry();
        var cvv = digits(randInt(0, Math.pow(10, net.cvv) - 1), net.cvv);
        return {
            network: net.id,
            networkName: net.name,
            number: number,
            display: groupNumber(number),
            month: exp.month,
            year: exp.year,
            shortYear: exp.shortYear,
            expiry: exp.month + "/" + exp.shortYear,
            cvv: cvv,
            name: pick(TEST_NAMES),
            luhn: true
        };
    }

    var STRIPE_CARDS = [
        { number: "4242424242424242", network: "visa", note: "Succeeds (Visa)." },
        { number: "4000002500003155", network: "visa", note: "Requires 3D Secure authentication." },
        { number: "4000000000009995", network: "visa", note: "Declines with insufficient funds." },
        { number: "4000000000000002", network: "visa", note: "Declines as a generic declined card." },
        { number: "5555555555554444", network: "mastercard", note: "Succeeds (Mastercard)." },
        { number: "378282246310005", network: "amex", note: "Succeeds (American Express)." },
        { number: "6011111111111117", network: "discover", note: "Succeeds (Discover)." },
        { number: "3056930009020004", network: "diners", note: "Succeeds (Diners Club)." },
        { number: "3566002020360505", network: "jcb", note: "Succeeds (JCB)." },
        { number: "6200000000000005", network: "unionpay", note: "Succeeds (UnionPay, Stripe fixture)." }
    ];

    root.TestCards = {
        NETWORKS: NETWORKS,
        generateCard: generateCard,
        luhnOk: luhnOk,
        detect: detect,
        groupNumber: groupNumber,
        STRIPE_CARDS: STRIPE_CARDS
    };

    function onReady(fn) {
        if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", fn);
        else fn();
    }
    function copyText(text) {
        if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text);
        var ta = document.createElement("textarea");
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
        return Promise.resolve();
    }
    function download(name, body, type) {
        var blob = new Blob([body], { type: type });
        var a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = name;
        a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); }, 500);
    }
    function esc(s) {
        return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
    }
    function logoHtml(net) {
        if (net === "mastercard") return "<span class=\"pay-card-logo-mc\" aria-hidden=\"true\"><i></i><i></i></span>";
        var labels = { visa: "VISA", amex: "AMEX", discover: "DISCOVER", jcb: "JCB", diners: "DINERS", unionpay: "UnionPay" };
        return "<span class=\"pay-card-logo\">" + (labels[net] || "") + "</span>";
    }

    function cardHtml(card, idx) {
        return (
            "<div class=\"pay-card-wrap\" data-idx=\"" + idx + "\">" +
            "<div class=\"pay-card-stage\">" +
            "<button type=\"button\" class=\"pay-card\" aria-label=\"Flip test " + esc(card.networkName) + " card to see the CVV\">" +
            "<div class=\"pay-card-face pay-card-front pay-card--" + card.network + "\">" +
            "<div class=\"pay-card-top\"><span class=\"pay-card-chip\" aria-hidden=\"true\"></span><span class=\"pay-card-contactless\" aria-hidden=\"true\"><span></span><span></span><span></span></span></div>" +
            "<div class=\"pay-card-number\">" + esc(card.display) + "</div>" +
            "<div class=\"pay-card-bottom\"><div><div class=\"pay-card-label\">Cardholder</div><div class=\"pay-card-name\">" + esc(card.name) + "</div></div><div><div class=\"pay-card-label\">Expires</div><div class=\"pay-card-exp\">" + esc(card.expiry) + "</div></div>" + logoHtml(card.network) + "</div>" +
            "</div>" +
            "<div class=\"pay-card-face pay-card-back pay-card--" + card.network + "\">" +
            "<div class=\"pay-card-stripe\"></div>" +
            "<div class=\"pay-card-label\">CVV</div>" +
            "<div class=\"pay-card-cvv-box\">" + esc(card.cvv) + "</div>" +
            "<p class=\"pay-card-hint\" style=\"margin-top:auto;opacity:.85\">Click to flip back. Test data only.</p>" +
            "</div></button></div>" +
            "<div class=\"pay-card-meta\">" +
            "<span>" + esc(card.networkName) + " · Luhn valid</span>" +
            "<button type=\"button\" data-copy=\"" + esc(card.number) + "\">Copy number</button>" +
            "<button type=\"button\" data-copy=\"" + esc(card.cvv) + "\">Copy CVV</button>" +
            "<button type=\"button\" data-copy=\"" + esc(card.number + " | " + card.expiry + " | " + card.cvv + " | " + card.name) + "\">Copy all</button>" +
            "</div></div>"
        );
    }

    onReady(function () {
        var list = document.getElementById("card-results");
        if (!list) return;
        var cards = [];
        function render() {
            list.innerHTML = cards.map(cardHtml).join("");
        }
        document.getElementById("card-generate").addEventListener("click", function () {
            var net = document.getElementById("card-network").value;
            var n = Math.max(1, Math.min(20, parseInt(document.getElementById("card-count").value, 10) || 1));
            var name = (document.getElementById("card-name").value || "").trim();
            var ids = net === "all" ? Object.keys(NETWORKS) : [net];
            cards = [];
            for (var i = 0; i < n; i += 1) {
                var c = generateCard(ids[i % ids.length]);
                if (name) c.name = name.toUpperCase();
                if (!luhnOk(c.number)) throw new Error("Luhn failed for " + c.number);
                cards.push(c);
            }
            render();
        });
        list.addEventListener("click", function (ev) {
            var flip = ev.target.closest(".pay-card");
            if (flip && !ev.target.closest("[data-copy]")) {
                flip.classList.toggle("is-flipped");
                return;
            }
            var btn = ev.target.closest("[data-copy]");
            if (btn) copyText(btn.getAttribute("data-copy"));
        });
        document.getElementById("card-export-csv").addEventListener("click", function () {
            var csv = "network,number,expiry,cvv,name,luhn\n" + cards.map(function (c) {
                return [c.networkName, c.number, c.expiry, c.cvv, c.name, "true"].map(function (x) { return JSON.stringify(x); }).join(",");
            }).join("\n");
            download("test-cards.csv", csv, "text/csv");
        });
        document.getElementById("card-export-json").addEventListener("click", function () {
            download("test-cards.json", JSON.stringify(cards, null, 2), "application/json");
        });
        document.getElementById("card-copy-all").addEventListener("click", function () {
            copyText(cards.map(function (c) { return c.number + " " + c.expiry + " " + c.cvv; }).join("\n"));
        });

        var stripeBox = document.getElementById("stripe-cards");
        if (stripeBox) {
            stripeBox.innerHTML = "<div style=\"overflow:auto\"><table class=\"result-table\"><thead><tr><th>Network</th><th>Number</th><th>Notes</th><th></th></tr></thead><tbody>" +
                STRIPE_CARDS.map(function (c) {
                    var valid = luhnOk(c.number);
                    return "<tr><td>" + esc(NETWORKS[c.network].name) + "</td><td class=\"mono\">" + esc(groupNumber(c.number)) + "</td><td>" + esc(c.note) + (valid ? " Luhn valid." : "") + "</td><td><button type=\"button\" data-copy=\"" + c.number + "\">Copy</button></td></tr>";
                }).join("") + "</tbody></table></div>";
            stripeBox.addEventListener("click", function (ev) {
                var btn = ev.target.closest("[data-copy]");
                if (btn) copyText(btn.getAttribute("data-copy"));
            });
        }

        document.getElementById("card-generate").click();
    });
})(typeof window !== "undefined" ? window : globalThis);
