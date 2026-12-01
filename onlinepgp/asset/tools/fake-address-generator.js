(function () {
    "use strict";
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
    function card(a) {
        return (
            "<article class=\"identity-grid\" style=\"margin-bottom:1rem\">" +
            "<div><dt>Street</dt><dd>" + esc(a.street) + "</dd></div>" +
            "<div><dt>City</dt><dd>" + esc(a.city) + "</dd></div>" +
            "<div><dt>" + esc(a.regionLabel) + "</dt><dd>" + esc(a.region) + "</dd></div>" +
            "<div><dt>" + esc(a.postalLabel) + "</dt><dd class=\"mono\">" + esc(a.postal) + "</dd></div>" +
            "<div><dt>Country</dt><dd>" + esc(a.country) + "</dd></div>" +
            "<div style=\"grid-column:1/-1\"><dt>Full address</dt><dd>" + esc(a.formatted) + "</dd></div>" +
            "<div style=\"grid-column:1/-1\" class=\"tool-actions\"><button type=\"button\" data-copy=\"" + esc(a.formatted) + "\">Copy address</button></div>" +
            "</article>"
        );
    }
    onReady(function () {
        var box = document.getElementById("address-results");
        if (!box || !window.TestDataLocales) return;
        var locSel = document.getElementById("address-locale");
        window.TestDataLocales.localeList().forEach(function (c) {
            var opt = document.createElement("option");
            opt.value = c.code;
            opt.textContent = c.name;
            locSel.appendChild(opt);
        });
        locSel.value = "US";
        var last = [];
        function generate() {
            var n = Math.max(1, Math.min(25, parseInt(document.getElementById("address-count").value, 10) || 1));
            last = [];
            for (var i = 0; i < n; i += 1) {
                var a = window.TestDataLocales.buildAddress(locSel.value);
                a.formatted = a.street + ", " + a.city + ", " + a.region + " " + a.postal + ", " + a.country;
                last.push(a);
            }
            box.innerHTML = last.map(card).join("");
        }
        document.getElementById("address-generate").addEventListener("click", generate);
        box.addEventListener("click", function (ev) {
            var btn = ev.target.closest("[data-copy]");
            if (btn) copyText(btn.getAttribute("data-copy"));
        });
        document.getElementById("address-copy-all").addEventListener("click", function () {
            copyText(last.map(function (a) { return a.formatted; }).join("\n"));
        });
        document.getElementById("address-export-csv").addEventListener("click", function () {
            var csv = "street,city,region,postal,country\n" + last.map(function (a) {
                return [a.street, a.city, a.region, a.postal, a.country].map(function (v) { return JSON.stringify(String(v)); }).join(",");
            }).join("\n");
            download("fake-addresses.csv", csv, "text/csv");
        });
        document.getElementById("address-export-json").addEventListener("click", function () {
            download("fake-addresses.json", JSON.stringify(last, null, 2), "application/json");
        });
        generate();
    });
})();
