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
    function card(id) {
        var a = id.address;
        return (
            "<article class=\"identity-grid\" style=\"margin-bottom:1rem\">" +
            "<div><dt>Name</dt><dd>" + esc(id.fullName) + "</dd></div>" +
            "<div><dt>Gender</dt><dd>" + esc(id.gender) + "</dd></div>" +
            "<div><dt>Birth date</dt><dd>" + esc(id.birthdate) + "</dd></div>" +
            "<div><dt>Username</dt><dd class=\"mono\">" + esc(id.username) + "</dd></div>" +
            "<div><dt>Email</dt><dd class=\"mono\">" + esc(id.email) + "</dd></div>" +
            "<div><dt>Phone</dt><dd class=\"mono\">" + esc(id.phone) + "</dd></div>" +
            "<div style=\"grid-column:1/-1\"><dt>Address</dt><dd>" + esc(a.formatted) + "</dd></div>" +
            "<div style=\"grid-column:1/-1\" class=\"tool-actions\"><button type=\"button\" data-copy=\"" + esc(id.fullName) + "\">Copy name</button>" +
            "<button type=\"button\" data-copy=\"" + esc(id.email) + "\">Copy email</button>" +
            "<button type=\"button\" data-copy=\"" + esc(a.formatted) + "\">Copy address</button>" +
            "<button type=\"button\" data-copy=\"" + esc(id.fullName + "\n" + id.email + "\n" + id.phone + "\n" + a.formatted) + "\">Copy profile</button></div>" +
            "</article>"
        );
    }
    onReady(function () {
        var box = document.getElementById("name-results");
        if (!box || !window.TestDataLocales) return;
        var locSel = document.getElementById("name-locale");
        window.TestDataLocales.localeList().forEach(function (c) {
            var opt = document.createElement("option");
            opt.value = c.code;
            opt.textContent = c.name;
            locSel.appendChild(opt);
        });
        locSel.value = "US";
        var last = [];
        function generate() {
            var n = Math.max(1, Math.min(25, parseInt(document.getElementById("name-count").value, 10) || 1));
            var g = document.getElementById("name-gender").value;
            last = [];
            for (var i = 0; i < n; i += 1) last.push(window.TestDataLocales.buildIdentity(locSel.value, g));
            box.innerHTML = last.map(card).join("");
        }
        document.getElementById("name-generate").addEventListener("click", generate);
        box.addEventListener("click", function (ev) {
            var btn = ev.target.closest("[data-copy]");
            if (btn) copyText(btn.getAttribute("data-copy"));
        });
        document.getElementById("name-copy-all").addEventListener("click", function () {
            copyText(last.map(function (id) { return id.fullName + "\n" + id.email + "\n" + id.phone + "\n" + id.address.formatted; }).join("\n\n"));
        });
        document.getElementById("name-export-csv").addEventListener("click", function () {
            var cols = ["fullName","gender","birthdate","email","username","phone","street","city","region","postal","country"];
            var csv = cols.join(",") + "\n" + last.map(function (id) {
                var row = [id.fullName, id.gender, id.birthdate, id.email, id.username, id.phone, id.address.street, id.address.city, id.address.region, id.address.postal, id.country];
                return row.map(function (v) { return JSON.stringify(String(v)); }).join(",");
            }).join("\n");
            download("fake-names.csv", csv, "text/csv");
        });
        document.getElementById("name-export-json").addEventListener("click", function () {
            download("fake-names.json", JSON.stringify(last, null, 2), "application/json");
        });
        generate();
    });
})();
