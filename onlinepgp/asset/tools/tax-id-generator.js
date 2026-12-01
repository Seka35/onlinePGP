/**
 * Tax ID generator and validator (client-side only).
 * Generated values are for testing, demos, and sample data. They are not issued
 * by any tax authority. Misuse for fraud is illegal.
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
    function pick(arr) {
        return arr[randInt(0, arr.length - 1)];
    }
    function digits(n, width) {
        var s = String(n);
        while (s.length < width) s = "0" + s;
        return s;
    }
    function onlyDigits(s) {
        return String(s || "").replace(/\D+/g, "");
    }
    function onlyAlnum(s) {
        return String(s || "").toUpperCase().replace(/[^A-Z0-9]+/g, "");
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
        if (!/^\d+$/.test(num) || num.length < 2) return false;
        return luhnCheckDigit(num.slice(0, -1)) === num.slice(-1);
    }
    function iso7064Mod1110Check(body) {
        var p = 10;
        for (var i = 0; i < body.length; i += 1) {
            p = (p + (body.charCodeAt(i) - 48)) % 10;
            if (p === 0) p = 10;
            p = (p * 2) % 11;
        }
        return String((11 - p) % 10);
    }
    function iso7064Mod1110Ok(num) {
        if (!/^\d+$/.test(num) || num.length < 2) return false;
        return iso7064Mod1110Check(num.slice(0, -1)) === num.slice(-1);
    }

    /* IRS campus / assignment prefixes currently treated as valid. */
    var EIN_PREFIXES = [
        "01","02","03","04","05","06","10","11","12","13","14","15","16",
        "20","21","22","23","24","25","26","27","30","31","32","33","34","35","36","37","38","39",
        "40","41","42","43","44","45","46","47","48","50","51","52","53","54","55","56","57","58","59",
        "60","61","62","63","64","65","66","67","68","71","72","73","74","75","76","77",
        "80","81","82","83","84","85","86","87","88","90","91","92","93","94","95","98","99"
    ];
    var EIN_PREFIX_SET = {};
    EIN_PREFIXES.forEach(function (p) { EIN_PREFIX_SET[p] = true; });

    var ITIN_GROUPS = {};
    ["70","71","72","73","74","75","76","77","78","79","80","81","82","83","84","85","86","87","88",
     "90","91","92","94","95","96","97","98","99"].forEach(function (g) { ITIN_GROUPS[g] = true; });

    var NINO_FIRST = "ABCEGHJKLMNOPRSTWXYZ";
    var NINO_SECOND = "ABCEGHJKLMNPRSTWXYZ";
    var NINO_SUFFIX = "ABCD";
    var NINO_BAD = { BG:1, GB:1, KN:1, NK:1, NT:1, TN:1, ZZ:1 };

    var ES_NIF_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE";

    var IT_CF_EVEN = {
        "0":0,"1":1,"2":2,"3":3,"4":4,"5":5,"6":6,"7":7,"8":8,"9":9,
        A:0,B:1,C:2,D:3,E:4,F:5,G:6,H:7,I:8,J:9,K:10,L:11,M:12,
        N:13,O:14,P:15,Q:16,R:17,S:18,T:19,U:20,V:21,W:22,X:23,Y:24,Z:25
    };
    var IT_CF_ODD = {
        "0":1,"1":0,"2":5,"3":7,"4":9,"5":13,"6":15,"7":17,"8":19,"9":21,
        A:1,B:0,C:5,D:7,E:9,F:13,G:15,H:17,I:19,J:21,K:2,L:4,M:18,
        N:20,O:11,P:3,Q:6,R:8,S:12,T:14,U:16,V:10,W:22,X:25,Y:24,Z:23
    };
    var IT_CF_CHECK = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    function itCfCheck(body15) {
        var sum = 0;
        for (var i = 0; i < 15; i += 1) {
            var ch = body15.charAt(i);
            sum += (i % 2 === 0) ? IT_CF_ODD[ch] : IT_CF_EVEN[ch];
        }
        return IT_CF_CHECK.charAt(sum % 26);
    }

    var TYPES = [];
    var TYPE_BY_ID = {};

    function add(t) {
        TYPES.push(t);
        TYPE_BY_ID[t.id] = t;
    }

    function ok(formatted, message, extra) {
        return { valid: true, formatted: formatted, message: message, extra: extra || "" };
    }
    function bad(message) {
        return { valid: false, formatted: "", message: message, extra: "" };
    }

    add({
        id: "us-ein",
        country: "US",
        countryName: "United States",
        name: "EIN",
        fullName: "Employer Identification Number (EIN)",
        notes: "Nine digits in the form XX-XXXXXXX. This tool only accepts IRS campus prefixes that are in the published valid list. There is no EIN checksum. Generated values are placeholders for tests and demos, not numbers issued by the IRS.",
        generate: function () {
            return pick(EIN_PREFIXES) + "-" + digits(randInt(0, 9999999), 7);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length === 0) return bad("Enter a 9-digit EIN, for example 12-3456789.");
            if (d.length !== 9) return bad("An EIN must have exactly 9 digits (XX-XXXXXXX).");
            var prefix = d.slice(0, 2);
            if (!EIN_PREFIX_SET[prefix]) {
                return bad("The prefix " + prefix + " is not a valid IRS EIN campus prefix.");
            }
            return ok(prefix + "-" + d.slice(2), "Valid Employer Identification Number (EIN) format, with a published IRS campus prefix. This is not a check of whether the IRS issued the number.");
        }
    });

    add({
        id: "us-ssn",
        country: "US",
        countryName: "United States",
        name: "SSN",
        fullName: "Social Security Number (SSN format, unissued 9xx range)",
        notes: "Generated values use area numbers 900-999 with a group that is not an ITIN group, so they stay in an unissued SSN range and are clearly test data.",
        generate: function () {
            var area = digits(randInt(900, 999), 3);
            var group;
            do {
                group = digits(randInt(1, 69), 2);
            } while (ITIN_GROUPS[group]);
            var serial = digits(randInt(1, 9999), 4);
            return area + "-" + group + "-" + serial;
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 9) return bad("An SSN has 9 digits in the form AAA-GG-SSSS.");
            var area = d.slice(0, 3);
            var group = d.slice(3, 5);
            var serial = d.slice(5);
            if (area === "000" || area === "666") return bad("Area number " + area + " is not used for SSNs.");
            if (group === "00") return bad("Group number 00 is not used.");
            if (serial === "0000") return bad("Serial number 0000 is not used.");
            var a = parseInt(area, 10);
            if (a >= 900 && a <= 999) {
                if (ITIN_GROUPS[group]) {
                    return bad("This 9xx number uses an ITIN group. Validate it as an ITIN, not as an SSN.");
                }
                return ok(area + "-" + group + "-" + serial, "Valid SSN format in an unissued 9xx test range. Not a Social Security Number issued by the SSA.");
            }
            return ok(area + "-" + group + "-" + serial, "Valid SSN format. This tool does not check whether the number was issued, and you should not use real SSNs as sample data.");
        }
    });

    add({
        id: "us-itin",
        country: "US",
        countryName: "United States",
        name: "ITIN",
        fullName: "Individual Taxpayer Identification Number (ITIN)",
        notes: "ITIN format is 9xx with a group of 70-88, 90-92, or 94-99. Generated values are format-valid test IDs only.",
        generate: function () {
            var area = digits(randInt(900, 999), 3);
            var groups = ["70","71","72","73","74","75","76","77","78","79","80","81","82","83","84","85","86","87","88","90","91","92","94","95","96","97","98","99"];
            return area + "-" + pick(groups) + "-" + digits(randInt(1, 9999), 4);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 9) return bad("An ITIN has 9 digits in the form 9xx-GG-SSSS.");
            var area = d.slice(0, 3);
            var group = d.slice(3, 5);
            var serial = d.slice(5);
            var a = parseInt(area, 10);
            if (a < 900 || a > 999) return bad("An ITIN area number must be in the 900-999 range.");
            if (!ITIN_GROUPS[group]) return bad("ITIN group numbers are 70-88, 90-92, or 94-99. " + group + " is not an ITIN group.");
            if (serial === "0000") return bad("Serial number 0000 is not used.");
            return ok(area + "-" + group + "-" + serial, "Valid ITIN format. This is not a check of whether the IRS issued the number.");
        }
    });

    add({
        id: "ca-sin",
        country: "CA",
        countryName: "Canada",
        name: "SIN",
        fullName: "Social Insurance Number (SIN)",
        notes: "Uses the public Luhn checksum. Generated values start with 0, a leading digit that is not used for issued SINs, so they stay in a test range.",
        generate: function () {
            var body = "0" + digits(randInt(0, 9999999), 7);
            return body.slice(0, 3) + "-" + body.slice(3, 6) + "-" + body.slice(6) + luhnCheckDigit(body);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 9) return bad("A SIN has 9 digits.");
            if (!luhnOk(d)) return bad("The Luhn checksum does not match.");
            var formatted = d.slice(0, 3) + "-" + d.slice(3, 6) + "-" + d.slice(6);
            if (d.charAt(0) === "0") {
                return ok(formatted, "Valid SIN checksum in an unissued leading-0 test range. Not a Social Insurance Number issued by Service Canada.");
            }
            return ok(formatted, "Valid SIN checksum. This tool does not check whether the number was issued.");
        }
    });

    add({
        id: "uk-nino",
        country: "GB",
        countryName: "United Kingdom",
        name: "NINO",
        fullName: "National Insurance Number (NINO)",
        notes: "Generated values use the documented QQ test prefix. They are not issued National Insurance numbers.",
        generate: function () {
            return "QQ " + digits(randInt(0, 999999), 6) + " " + pick(NINO_SUFFIX.split(""));
        },
        validate: function (raw) {
            var s = String(raw || "").toUpperCase().replace(/\s+/g, "");
            if (!/^[A-Z]{2}\d{6}[A-Z]$/.test(s)) return bad("A NINO looks like two letters, six digits, and a suffix letter A-D, for example QQ123456C.");
            var p1 = s.charAt(0);
            var p2 = s.charAt(1);
            var suffix = s.charAt(8);
            var prefix = s.slice(0, 2);
            if (NINO_SUFFIX.indexOf(suffix) === -1) return bad("The suffix must be A, B, C, or D.");
            if (prefix === "QQ") {
                return ok("QQ " + s.slice(2, 8) + " " + suffix, "Valid National Insurance Number format using the documented QQ test prefix.");
            }
            if (NINO_FIRST.indexOf(p1) === -1 || NINO_SECOND.indexOf(p2) === -1) {
                return bad("The prefix " + prefix + " uses a letter that is not allowed in a NINO.");
            }
            if (NINO_BAD[prefix]) return bad("The prefix " + prefix + " is not used for National Insurance numbers.");
            return ok(prefix + " " + s.slice(2, 8) + " " + suffix, "Valid National Insurance Number format. This is not a check of whether HMRC issued the number.");
        }
    });

    add({
        id: "uk-utr",
        country: "GB",
        countryName: "United Kingdom",
        name: "UTR",
        fullName: "Unique Taxpayer Reference (UTR)",
        notes: "A UTR is 10 digits. HMRC does not publish a checksum, so this tool checks format only.",
        generate: function () {
            return digits(randInt(0, 9999999999), 10);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 10) return bad("A UTR has exactly 10 digits.");
            return ok(d, "Valid UTR format (10 digits). HMRC does not publish a checksum, so this is a format check only.");
        }
    });

    add({
        id: "au-tfn",
        country: "AU",
        countryName: "Australia",
        name: "TFN",
        fullName: "Tax File Number (TFN)",
        notes: "Uses the published 9-digit TFN weighted checksum.",
        generate: function () {
            var weights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
            var body, sum, i, d;
            do {
                body = digits(randInt(0, 99999999), 8);
                sum = 0;
                for (i = 0; i < 8; i += 1) sum += (body.charCodeAt(i) - 48) * weights[i];
                for (d = 0; d <= 9; d += 1) {
                    if ((sum + d * 10) % 11 === 0) return body + String(d);
                }
            } while (true);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            var weights9 = [1, 4, 3, 7, 5, 8, 6, 9, 10];
            var weights8 = [10, 7, 8, 4, 6, 3, 5, 1];
            var sum = 0, i;
            if (d.length === 9) {
                for (i = 0; i < 9; i += 1) sum += (d.charCodeAt(i) - 48) * weights9[i];
                if (sum % 11 !== 0) return bad("The TFN checksum does not match.");
                return ok(d, "Valid Tax File Number checksum.");
            }
            if (d.length === 8) {
                for (i = 0; i < 8; i += 1) sum += (d.charCodeAt(i) - 48) * weights8[i];
                if (sum % 11 !== 0) return bad("The TFN checksum does not match.");
                return ok(d, "Valid 8-digit Tax File Number checksum.");
            }
            return bad("A TFN has 8 or 9 digits.");
        }
    });

    add({
        id: "au-abn",
        country: "AU",
        countryName: "Australia",
        name: "ABN",
        fullName: "Australian Business Number (ABN)",
        notes: "Uses the published 11-digit ABN weighted checksum (mod 89).",
        generate: function () {
            var weights = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
            var rest, first, body, sum, i;
            do {
                rest = digits(randInt(0, 9999999999), 10);
                for (first = 1; first <= 9; first += 1) {
                    body = String(first) + rest;
                    sum = (first - 1) * weights[0];
                    for (i = 1; i < 11; i += 1) sum += (body.charCodeAt(i) - 48) * weights[i];
                    if (sum % 89 === 0) {
                        return body.slice(0, 2) + " " + body.slice(2, 5) + " " + body.slice(5, 8) + " " + body.slice(8);
                    }
                }
            } while (true);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 11) return bad("An ABN has 11 digits.");
            var weights = [10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19];
            var sum = (d.charCodeAt(0) - 49) * weights[0];
            for (var i = 1; i < 11; i += 1) sum += (d.charCodeAt(i) - 48) * weights[i];
            if (sum % 89 !== 0) return bad("The ABN checksum does not match.");
            return ok(d.slice(0, 2) + " " + d.slice(2, 5) + " " + d.slice(5, 8) + " " + d.slice(8), "Valid Australian Business Number checksum.");
        }
    });

    add({
        id: "fr-siren",
        country: "FR",
        countryName: "France",
        name: "SIREN",
        fullName: "SIREN",
        notes: "Uses the Luhn checksum on 9 digits.",
        generate: function () {
            var body = digits(randInt(0, 99999999), 8);
            return body + luhnCheckDigit(body);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 9) return bad("A SIREN has 9 digits.");
            if (!luhnOk(d)) return bad("The SIREN Luhn checksum does not match.");
            return ok(d, "Valid SIREN checksum.");
        }
    });

    add({
        id: "fr-siret",
        country: "FR",
        countryName: "France",
        name: "SIRET",
        fullName: "SIRET",
        notes: "Uses the Luhn checksum on 14 digits (SIREN plus a 5-digit NIC).",
        generate: function () {
            var sirenBody = digits(randInt(0, 99999999), 8);
            var siren = sirenBody + luhnCheckDigit(sirenBody);
            var nic4 = digits(randInt(0, 9999), 4);
            return siren + nic4 + luhnCheckDigit(siren + nic4);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 14) return bad("A SIRET has 14 digits.");
            if (!luhnOk(d)) return bad("The SIRET Luhn checksum does not match.");
            return ok(d, "Valid SIRET checksum.");
        }
    });

    add({
        id: "fr-nir",
        country: "FR",
        countryName: "France",
        name: "NIR",
        fullName: "NIR (numero de securite sociale)",
        notes: "Uses the official key: 97 minus the 13-digit body modulo 97. Generated values use months 01-12 and departments 01-95.",
        generate: function () {
            var sex = pick(["1", "2"]);
            var year = digits(randInt(0, 99), 2);
            var month = digits(randInt(1, 12), 2);
            var dept = digits(randInt(1, 95), 2);
            var comm = digits(randInt(1, 999), 3);
            var order = digits(randInt(1, 999), 3);
            var body = sex + year + month + dept + comm + order;
            var key = digits(97 - (Number(body) % 97), 2);
            return body + " " + key;
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 15) return bad("A NIR has 15 digits (13-digit body plus a 2-digit key).");
            var body = d.slice(0, 13);
            var key = d.slice(13);
            if (digits(97 - (Number(body) % 97), 2) !== key) return bad("The NIR key (modulo 97) does not match.");
            return ok(body + " " + key, "Valid NIR key (97-n mod 97).");
        }
    });

    add({
        id: "fr-vat",
        country: "FR",
        countryName: "France",
        name: "VAT",
        fullName: "French VAT (TVA)",
        notes: "FR plus a 2-digit key derived from the SIREN, plus the 9-digit SIREN.",
        generate: function () {
            var body = digits(randInt(0, 99999999), 8);
            var siren = body + luhnCheckDigit(body);
            var key = digits((12 + 3 * (Number(siren) % 97)) % 97, 2);
            return "FR" + key + siren;
        },
        validate: function (raw) {
            var s = onlyAlnum(raw);
            if (!/^FR[0-9A-Z]{2}\d{9}$/.test(s)) return bad("A French VAT number looks like FR, a 2-character key, and a 9-digit SIREN.");
            var siren = s.slice(4);
            if (!luhnOk(siren)) return bad("The SIREN Luhn checksum does not match.");
            if (/^\d{2}$/.test(s.slice(2, 4))) {
                var expect = digits((12 + 3 * (Number(siren) % 97)) % 97, 2);
                if (s.slice(2, 4) !== expect) return bad("The French VAT key does not match the SIREN.");
            }
            return ok("FR" + s.slice(2, 4) + " " + siren, "Valid French VAT number.");
        }
    });

    function deIdnrBody() {
        var digitsSet, i, d, twice, body;
        do {
            digitsSet = [];
            for (i = 0; i <= 9; i += 1) digitsSet.push(i);
            twice = randInt(0, 9);
            body = [];
            body.push(String(randInt(1, 9)));
            var used = {};
            used[body[0]] = 1;
            while (body.length < 10) {
                d = randInt(0, 9);
                if (used[d] && d !== twice) continue;
                if (used[d] === 2) continue;
                if (!used[d] && Object.keys(used).length >= 9 && d !== twice) continue;
                used[d] = (used[d] || 0) + 1;
                body.push(String(d));
            }
            var counts = {};
            for (i = 0; i < 10; i += 1) counts[body[i]] = (counts[body[i]] || 0) + 1;
            var doubles = 0;
            var okShape = true;
            Object.keys(counts).forEach(function (k) {
                if (counts[k] === 2) doubles += 1;
                else if (counts[k] !== 1) okShape = false;
            });
            if (okShape && doubles === 1 && body[0] !== "0") return body.join("");
        } while (true);
    }

    add({
        id: "de-idnr",
        country: "DE",
        countryName: "Germany",
        name: "IdNr",
        fullName: "Steuerliche Identifikationsnummer (IdNr)",
        notes: "11 digits with the ISO 7064 MOD 11,10 check digit, and the official uniqueness rule on the first 10 digits.",
        generate: function () {
            var body = deIdnrBody();
            return body + iso7064Mod1110Check(body);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 11) return bad("A German IdNr has 11 digits.");
            if (d.charAt(0) === "0") return bad("The first digit of an IdNr cannot be 0.");
            if (!iso7064Mod1110Ok(d)) return bad("The ISO 7064 MOD 11,10 checksum does not match.");
            var counts = {};
            for (var i = 0; i < 10; i += 1) {
                counts[d.charAt(i)] = (counts[d.charAt(i)] || 0) + 1;
            }
            var doubles = 0;
            var badCount = false;
            Object.keys(counts).forEach(function (k) {
                if (counts[k] === 2) doubles += 1;
                else if (counts[k] !== 1) badCount = true;
            });
            if (badCount || doubles !== 1) return bad("The first 10 digits must contain each used digit once, except for exactly one digit that appears twice.");
            return ok(d, "Valid German tax identification number (IdNr) checksum and structure.");
        }
    });

    add({
        id: "de-vat",
        country: "DE",
        countryName: "Germany",
        name: "VAT",
        fullName: "German VAT (USt-IdNr)",
        notes: "DE plus 9 digits with an ISO 7064 MOD 11,10 check digit.",
        generate: function () {
            var body = digits(randInt(0, 99999999), 8);
            return "DE" + body + iso7064Mod1110Check(body);
        },
        validate: function (raw) {
            var s = onlyAlnum(raw);
            if (!/^DE\d{9}$/.test(s)) return bad("A German VAT number looks like DE followed by 9 digits.");
            if (!iso7064Mod1110Ok(s.slice(2))) return bad("The ISO 7064 MOD 11,10 checksum does not match.");
            return ok("DE" + s.slice(2), "Valid German VAT number checksum.");
        }
    });

    add({
        id: "it-cf",
        country: "IT",
        countryName: "Italy",
        name: "Codice fiscale",
        fullName: "Codice fiscale",
        notes: "16-character codes with the official check character. Generated values use a valid check character on a fictional body.",
        generate: function () {
            var letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            var months = "ABCDEHLMPRST";
            var surname = pick(letters.split("")) + pick(letters.split("")) + pick(letters.split(""));
            var first = pick(letters.split("")) + pick(letters.split("")) + pick(letters.split(""));
            var year = digits(randInt(0, 99), 2);
            var month = months.charAt(randInt(0, 11));
            var day = digits(randInt(1, 28) + pick([0, 40]), 2);
            var commune = pick(letters.split("")) + digits(randInt(0, 999), 3);
            var body = surname + first + year + month + day + commune;
            return body + itCfCheck(body);
        },
        validate: function (raw) {
            var s = onlyAlnum(raw);
            if (!/^[A-Z]{6}\d{2}[A-EHLMPRST]\d{2}[A-Z]\d{3}[A-Z]$/.test(s)) {
                return bad("A codice fiscale has 16 characters in the official pattern, including a final check letter.");
            }
            var expect = itCfCheck(s.slice(0, 15));
            if (s.charAt(15) !== expect) return bad("The codice fiscale check character does not match (expected " + expect + ").");
            return ok(s, "Valid codice fiscale check character.");
        }
    });

    add({
        id: "it-piva",
        country: "IT",
        countryName: "Italy",
        name: "P.IVA",
        fullName: "Partita IVA",
        notes: "11 digits with the official Italian VAT checksum.",
        generate: function () {
            var body = digits(randInt(0, 999999999), 10);
            var sum = 0;
            for (var i = 0; i < 10; i += 1) {
                var d = body.charCodeAt(i) - 48;
                if (i % 2 === 0) sum += d;
                else {
                    d *= 2;
                    if (d > 9) d -= 9;
                    sum += d;
                }
            }
            return body + String((10 - (sum % 10)) % 10);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 11) return bad("An Italian P.IVA has 11 digits.");
            var sum = 0;
            for (var i = 0; i < 10; i += 1) {
                var n = d.charCodeAt(i) - 48;
                if (i % 2 === 0) sum += n;
                else {
                    n *= 2;
                    if (n > 9) n -= 9;
                    sum += n;
                }
            }
            if (String((10 - (sum % 10)) % 10) !== d.charAt(10)) return bad("The P.IVA checksum does not match.");
            return ok(d, "Valid Italian P.IVA checksum.");
        }
    });

    add({
        id: "es-nif",
        country: "ES",
        countryName: "Spain",
        name: "NIF",
        fullName: "NIF (DNI)",
        notes: "8 digits plus a check letter from the official mod-23 table.",
        generate: function () {
            var n = randInt(0, 99999999);
            return digits(n, 8) + ES_NIF_LETTERS.charAt(n % 23);
        },
        validate: function (raw) {
            var s = onlyAlnum(raw);
            if (!/^\d{8}[A-Z]$/.test(s)) return bad("A NIF has 8 digits followed by a check letter.");
            var expect = ES_NIF_LETTERS.charAt(Number(s.slice(0, 8)) % 23);
            if (s.charAt(8) !== expect) return bad("The NIF check letter does not match (expected " + expect + ").");
            return ok(s.slice(0, 8) + "-" + s.charAt(8), "Valid Spanish NIF check letter.");
        }
    });

    add({
        id: "es-nie",
        country: "ES",
        countryName: "Spain",
        name: "NIE",
        fullName: "NIE",
        notes: "X, Y, or Z, plus 7 digits, plus a check letter. X, Y, and Z map to 0, 1, and 2.",
        generate: function () {
            var letter = pick(["X", "Y", "Z"]);
            var map = { X: "0", Y: "1", Z: "2" };
            var n = randInt(0, 9999999);
            var code = Number(map[letter] + digits(n, 7));
            return letter + digits(n, 7) + ES_NIF_LETTERS.charAt(code % 23);
        },
        validate: function (raw) {
            var s = onlyAlnum(raw);
            if (!/^[XYZ]\d{7}[A-Z]$/.test(s)) return bad("A NIE starts with X, Y, or Z, then 7 digits, then a check letter.");
            var map = { X: "0", Y: "1", Z: "2" };
            var code = Number(map[s.charAt(0)] + s.slice(1, 8));
            var expect = ES_NIF_LETTERS.charAt(code % 23);
            if (s.charAt(8) !== expect) return bad("The NIE check letter does not match (expected " + expect + ").");
            return ok(s.charAt(0) + "-" + s.slice(1, 8) + "-" + s.charAt(8), "Valid Spanish NIE check letter.");
        }
    });

    add({
        id: "nl-bsn",
        country: "NL",
        countryName: "Netherlands",
        name: "BSN",
        fullName: "Burgerservicenummer (BSN)",
        notes: "Uses the 11-proef checksum.",
        generate: function () {
            var body, sum, i;
            do {
                body = digits(randInt(0, 99999999), 8);
                sum = 0;
                for (i = 0; i < 8; i += 1) sum += (body.charCodeAt(i) - 48) * (9 - i);
                var check = sum % 11;
                if (check === 10) continue;
                return body + String(check);
            } while (true);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length === 8) d = "0" + d;
            if (d.length !== 9) return bad("A BSN has 8 or 9 digits.");
            var sum = 0;
            for (var i = 0; i < 8; i += 1) sum += (d.charCodeAt(i) - 48) * (9 - i);
            sum -= (d.charCodeAt(8) - 48);
            if (sum % 11 !== 0) return bad("The BSN 11-proef checksum does not match.");
            return ok(d, "Valid BSN checksum (11-proef).");
        }
    });

    add({
        id: "be-nn",
        country: "BE",
        countryName: "Belgium",
        name: "National number",
        fullName: "Belgian national number",
        notes: "YYMMDD plus a 3-digit sequence plus a 97-checksum. For births in 2000 or later the checksum is taken on a number prefixed with 2.",
        generate: function () {
            var year = randInt(0, 99);
            var yyyy = year >= 26 ? 1900 + year : 2000 + year;
            var body = digits(year, 2) + digits(randInt(1, 12), 2) + digits(randInt(1, 28), 2) + digits(randInt(0, 999), 3);
            var base = (yyyy >= 2000 ? "2" : "") + body;
            var key = digits(97 - (Number(base) % 97), 2);
            return body.slice(0, 6) + "-" + body.slice(6) + "-" + key;
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 11) return bad("A Belgian national number has 11 digits.");
            var body = d.slice(0, 9);
            var key = d.slice(9);
            var k1 = digits(97 - (Number(body) % 97), 2);
            var k2 = digits(97 - (Number("2" + body) % 97), 2);
            if (key !== k1 && key !== k2) return bad("The Belgian 97-checksum does not match.");
            return ok(body.slice(0, 6) + "-" + body.slice(6) + "-" + key, "Valid Belgian national number checksum.");
        }
    });

    add({
        id: "pl-pesel",
        country: "PL",
        countryName: "Poland",
        name: "PESEL",
        fullName: "PESEL",
        notes: "11 digits with the official weighted checksum.",
        generate: function () {
            var year = randInt(1950, 2025);
            var month = randInt(1, 12);
            var m = month;
            if (year >= 2000 && year <= 2099) m += 20;
            else if (year >= 1900 && year <= 1999) m += 0;
            var body = digits(year % 100, 2) + digits(m, 2) + digits(randInt(1, 28), 2) + digits(randInt(0, 9999), 4);
            var weights = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3];
            var sum = 0;
            for (var i = 0; i < 10; i += 1) sum += (body.charCodeAt(i) - 48) * weights[i];
            return body + String((10 - (sum % 10)) % 10);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 11) return bad("A PESEL has 11 digits.");
            var weights = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3];
            var sum = 0;
            for (var i = 0; i < 10; i += 1) sum += (d.charCodeAt(i) - 48) * weights[i];
            if (String((10 - (sum % 10)) % 10) !== d.charAt(10)) return bad("The PESEL checksum does not match.");
            return ok(d, "Valid PESEL checksum.");
        }
    });

    add({
        id: "pl-nip",
        country: "PL",
        countryName: "Poland",
        name: "NIP",
        fullName: "NIP",
        notes: "10 digits with the official weighted checksum. A remainder of 10 is not used.",
        generate: function () {
            var weights = [6, 5, 7, 2, 3, 4, 5, 6, 7];
            var body, sum, i, r;
            do {
                body = digits(randInt(0, 999999999), 9);
                sum = 0;
                for (i = 0; i < 9; i += 1) sum += (body.charCodeAt(i) - 48) * weights[i];
                r = sum % 11;
            } while (r === 10);
            return body + String(r);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 10) return bad("A NIP has 10 digits.");
            var weights = [6, 5, 7, 2, 3, 4, 5, 6, 7];
            var sum = 0;
            for (var i = 0; i < 9; i += 1) sum += (d.charCodeAt(i) - 48) * weights[i];
            var r = sum % 11;
            if (r === 10 || String(r) !== d.charAt(9)) return bad("The NIP checksum does not match.");
            return ok(d, "Valid NIP checksum.");
        }
    });

    add({
        id: "pt-nif",
        country: "PT",
        countryName: "Portugal",
        name: "NIF",
        fullName: "Portuguese NIF",
        notes: "9 digits with the official mod-11 check digit. Generated values start with 1, 2, or 3 for personal test IDs.",
        generate: function () {
            var body = pick(["1", "2", "3"]) + digits(randInt(0, 9999999), 7);
            var weights = [9, 8, 7, 6, 5, 4, 3, 2];
            var sum = 0;
            for (var i = 0; i < 8; i += 1) sum += (body.charCodeAt(i) - 48) * weights[i];
            var r = 11 - (sum % 11);
            if (r >= 10) r = 0;
            return body + String(r);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 9) return bad("A Portuguese NIF has 9 digits.");
            var weights = [9, 8, 7, 6, 5, 4, 3, 2];
            var sum = 0;
            for (var i = 0; i < 8; i += 1) sum += (d.charCodeAt(i) - 48) * weights[i];
            var r = 11 - (sum % 11);
            if (r >= 10) r = 0;
            if (String(r) !== d.charAt(8)) return bad("The NIF checksum does not match.");
            return ok(d, "Valid Portuguese NIF checksum.");
        }
    });

    add({
        id: "hr-oib",
        country: "HR",
        countryName: "Croatia",
        name: "OIB",
        fullName: "OIB",
        notes: "11 digits with an ISO 7064 MOD 11,10 check digit.",
        generate: function () {
            var body = digits(randInt(0, 9999999999), 10);
            return body + iso7064Mod1110Check(body);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 11) return bad("An OIB has 11 digits.");
            if (!iso7064Mod1110Ok(d)) return bad("The ISO 7064 MOD 11,10 checksum does not match.");
            return ok(d, "Valid Croatian OIB checksum.");
        }
    });

    function brCpfCheck(body9) {
        var sum = 0, i;
        for (i = 0; i < 9; i += 1) sum += (body9.charCodeAt(i) - 48) * (10 - i);
        var d1 = (sum * 10) % 11;
        if (d1 === 10) d1 = 0;
        var body10 = body9 + String(d1);
        sum = 0;
        for (i = 0; i < 10; i += 1) sum += (body10.charCodeAt(i) - 48) * (11 - i);
        var d2 = (sum * 10) % 11;
        if (d2 === 10) d2 = 0;
        return String(d1) + String(d2);
    }

    add({
        id: "br-cpf",
        country: "BR",
        countryName: "Brazil",
        name: "CPF",
        fullName: "CPF",
        notes: "11 digits with the two official CPF check digits.",
        generate: function () {
            var body = digits(randInt(0, 999999999), 9);
            var check = brCpfCheck(body);
            var full = body + check;
            return full.slice(0, 3) + "." + full.slice(3, 6) + "." + full.slice(6, 9) + "-" + full.slice(9);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 11) return bad("A CPF has 11 digits.");
            if (/^(\d)\1{10}$/.test(d)) return bad("A CPF cannot be 11 identical digits.");
            if (brCpfCheck(d.slice(0, 9)) !== d.slice(9)) return bad("The CPF check digits do not match.");
            return ok(d.slice(0, 3) + "." + d.slice(3, 6) + "." + d.slice(6, 9) + "-" + d.slice(9), "Valid CPF checksum.");
        }
    });

    function brCnpjCheck(body12) {
        var w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        var w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
        var sum = 0, i;
        for (i = 0; i < 12; i += 1) sum += (body12.charCodeAt(i) - 48) * w1[i];
        var d1 = sum % 11;
        d1 = d1 < 2 ? 0 : 11 - d1;
        var body13 = body12 + String(d1);
        sum = 0;
        for (i = 0; i < 13; i += 1) sum += (body13.charCodeAt(i) - 48) * w2[i];
        var d2 = sum % 11;
        d2 = d2 < 2 ? 0 : 11 - d2;
        return String(d1) + String(d2);
    }

    add({
        id: "br-cnpj",
        country: "BR",
        countryName: "Brazil",
        name: "CNPJ",
        fullName: "CNPJ",
        notes: "14 digits with the two official CNPJ check digits.",
        generate: function () {
            var body = digits(randInt(0, 999999999999), 12);
            var full = body + brCnpjCheck(body);
            return full.slice(0, 2) + "." + full.slice(2, 5) + "." + full.slice(5, 8) + "/" + full.slice(8, 12) + "-" + full.slice(12);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 14) return bad("A CNPJ has 14 digits.");
            if (/^(\d)\1{13}$/.test(d)) return bad("A CNPJ cannot be 14 identical digits.");
            if (brCnpjCheck(d.slice(0, 12)) !== d.slice(12)) return bad("The CNPJ check digits do not match.");
            return ok(d.slice(0, 2) + "." + d.slice(2, 5) + "." + d.slice(5, 8) + "/" + d.slice(8, 12) + "-" + d.slice(12), "Valid CNPJ checksum.");
        }
    });

    add({
        id: "in-pan",
        country: "IN",
        countryName: "India",
        name: "PAN",
        fullName: "Permanent Account Number (PAN)",
        notes: "10-character format check only. The fourth character encodes the holder type (P for a person). India does not publish a PAN checksum in the same way as a Luhn key.",
        generate: function () {
            var L = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            function letters(n) {
                var s = "", i;
                for (i = 0; i < n; i += 1) s += L.charAt(randInt(0, 25));
                return s;
            }
            return letters(3) + "P" + letters(1) + digits(randInt(0, 9999), 4) + letters(1);
        },
        validate: function (raw) {
            var s = onlyAlnum(raw);
            if (!/^[A-Z]{5}\d{4}[A-Z]$/.test(s)) return bad("A PAN has 5 letters, 4 digits, and a final letter, for example ABCDE1234F.");
            return ok(s, "Valid PAN format. This is a format check only; a public checksum is not applied.");
        }
    });

    add({
        id: "se-pnr",
        country: "SE",
        countryName: "Sweden",
        name: "Personnummer",
        fullName: "Swedish personnummer",
        notes: "Uses the official Luhn checksum on the 10-digit form YYMMDDNNNC.",
        generate: function () {
            var body = digits(randInt(50, 99), 2) + digits(randInt(1, 12), 2) + digits(randInt(1, 28), 2) + digits(randInt(0, 999), 3);
            return body.slice(0, 6) + "-" + body.slice(6) + luhnCheckDigit(body);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length === 12) d = d.slice(2);
            if (d.length !== 10) return bad("A personnummer has 10 digits (YYMMDD-NNNC), or 12 with a century prefix.");
            if (!luhnOk(d)) return bad("The personnummer Luhn checksum does not match.");
            return ok(d.slice(0, 6) + "-" + d.slice(6), "Valid Swedish personnummer checksum.");
        }
    });

    add({
        id: "no-fnr",
        country: "NO",
        countryName: "Norway",
        name: "Fodselsnummer",
        fullName: "Norwegian fodselsnummer",
        notes: "11 digits with two official modulo-11 check digits.",
        generate: function () {
            var w1 = [3, 7, 6, 1, 8, 9, 4, 5, 2];
            var w2 = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
            var body, sum, i, d1, d2;
            do {
                body = digits(randInt(1, 28), 2) + digits(randInt(1, 12), 2) + digits(randInt(0, 99), 2) + digits(randInt(0, 999), 3);
                sum = 0;
                for (i = 0; i < 9; i += 1) sum += (body.charCodeAt(i) - 48) * w1[i];
                d1 = 11 - (sum % 11);
                if (d1 === 11) d1 = 0;
                if (d1 === 10) continue;
                var b10 = body + String(d1);
                sum = 0;
                for (i = 0; i < 10; i += 1) sum += (b10.charCodeAt(i) - 48) * w2[i];
                d2 = 11 - (sum % 11);
                if (d2 === 11) d2 = 0;
                if (d2 === 10) continue;
                return b10 + String(d2);
            } while (true);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 11) return bad("A fodselsnummer has 11 digits.");
            var w1 = [3, 7, 6, 1, 8, 9, 4, 5, 2];
            var w2 = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
            var sum = 0, i;
            for (i = 0; i < 9; i += 1) sum += (d.charCodeAt(i) - 48) * w1[i];
            var d1 = 11 - (sum % 11);
            if (d1 === 11) d1 = 0;
            if (d1 === 10 || String(d1) !== d.charAt(9)) return bad("The first fodselsnummer check digit does not match.");
            sum = 0;
            for (i = 0; i < 10; i += 1) sum += (d.charCodeAt(i) - 48) * w2[i];
            var d2 = 11 - (sum % 11);
            if (d2 === 11) d2 = 0;
            if (d2 === 10 || String(d2) !== d.charAt(10)) return bad("The second fodselsnummer check digit does not match.");
            return ok(d, "Valid Norwegian fodselsnummer checksum.");
        }
    });

    var FI_CHECK = "0123456789ABCDEFHJKLMNPRSTUVWXY";
    add({
        id: "fi-hetu",
        country: "FI",
        countryName: "Finland",
        name: "Hetu",
        fullName: "Finnish personal identity code (hetu)",
        notes: "Uses the official check character from the remainder table.",
        generate: function () {
            var day = digits(randInt(1, 28), 2);
            var month = digits(randInt(1, 12), 2);
            var year = digits(randInt(0, 99), 2);
            var century = pick(["A", "-"]);
            var nnn = digits(randInt(2, 899), 3);
            var body = day + month + year + nnn;
            var check = FI_CHECK.charAt(Number(body) % 31);
            return day + month + year + century + nnn + check;
        },
        validate: function (raw) {
            var s = String(raw || "").toUpperCase().replace(/\s+/g, "");
            if (!/^\d{6}[-+A]\d{3}[0-9A-Y]$/.test(s)) return bad("A Finnish personal identity code looks like DDMMYYCZZZQ.");
            var body = s.slice(0, 6) + s.slice(7, 10);
            var expect = FI_CHECK.charAt(Number(body) % 31);
            if (s.charAt(10) !== expect) return bad("The hetu check character does not match (expected " + expect + ").");
            return ok(s, "Valid Finnish personal identity code checksum.");
        }
    });

    add({
        id: "nz-ird",
        country: "NZ",
        countryName: "New Zealand",
        name: "IRD",
        fullName: "IRD number",
        notes: "Uses the published IRD modulus-11 checksum, including the alternate weight set.",
        generate: function () {
            var w1 = [3, 2, 7, 6, 5, 4, 3, 2];
            var w2 = [7, 4, 3, 2, 5, 6, 7, 4]; /* applied to 8-digit bases; 9-digit uses extra leading weight in official spec */
            var body, sum, i, r, check;
            do {
                body = digits(randInt(10000000, 99999999), 8);
                sum = 0;
                for (i = 0; i < 8; i += 1) sum += (body.charCodeAt(i) - 48) * w1[i];
                r = sum % 11;
                check = r === 0 ? 0 : 11 - r;
                if (check !== 10) return body + String(check);
                sum = 0;
                for (i = 0; i < 8; i += 1) sum += (body.charCodeAt(i) - 48) * w2[i];
                r = sum % 11;
                check = r === 0 ? 0 : 11 - r;
                if (check !== 10) return body + String(check);
            } while (true);
        },
        validate: function (raw) {
            var d = onlyDigits(raw);
            if (d.length !== 8 && d.length !== 9) return bad("An IRD number has 8 or 9 digits.");
            if (d.length === 8) d = "0" + d;
            var base = d.slice(0, 8);
            var actual = d.charAt(8);
            var w1 = [3, 2, 7, 6, 5, 4, 3, 2];
            var w2 = [7, 4, 3, 2, 5, 6, 7, 4];
            function checkWith(w) {
                var sum = 0, i;
                for (i = 0; i < 8; i += 1) sum += (base.charCodeAt(i) - 48) * w[i];
                var r = sum % 11;
                var check = r === 0 ? 0 : 11 - r;
                return check;
            }
            var c1 = checkWith(w1);
            if (c1 !== 10 && String(c1) === actual) return ok(d, "Valid New Zealand IRD checksum.");
            var c2 = checkWith(w2);
            if (c2 !== 10 && String(c2) === actual) return ok(d, "Valid New Zealand IRD checksum.");
            return bad("The IRD checksum does not match.");
        }
    });

    add({
        id: "ch-uid",
        country: "CH",
        countryName: "Switzerland",
        name: "UID",
        fullName: "Swiss UID (CHE)",
        notes: "CHE-XXX.XXX.XXX with an ISO 7064 MOD 11,10 check digit on the 9-digit body.",
        generate: function () {
            var body = digits(randInt(0, 99999999), 8);
            var full = body + iso7064Mod1110Check(body);
            return "CHE-" + full.slice(0, 3) + "." + full.slice(3, 6) + "." + full.slice(6);
        },
        validate: function (raw) {
            var s = onlyAlnum(raw);
            if (s.indexOf("CHE") === 0) s = s.slice(3);
            var d = onlyDigits(s);
            if (d.length !== 9) return bad("A Swiss UID has 9 digits after the CHE prefix.");
            if (!iso7064Mod1110Ok(d)) return bad("The ISO 7064 MOD 11,10 checksum does not match.");
            return ok("CHE-" + d.slice(0, 3) + "." + d.slice(3, 6) + "." + d.slice(6), "Valid Swiss UID checksum.");
        }
    });

    function countries() {
        var map = {};
        var list = [];
        TYPES.forEach(function (t) {
            if (!map[t.country]) {
                map[t.country] = { code: t.country, name: t.countryName, types: [] };
                list.push(map[t.country]);
            }
            map[t.country].types.push(t);
        });
        list.sort(function (a, b) { return a.name.localeCompare(b.name); });
        return list;
    }

    function generate(typeId) {
        var t = TYPE_BY_ID[typeId];
        if (!t) return "";
        return t.generate();
    }

    function validate(typeId, value) {
        var t = TYPE_BY_ID[typeId];
        if (!t) return bad("Unknown tax ID type.");
        return t.validate(value);
    }

    function generateValid(typeId) {
        var value = generate(typeId);
        var result = validate(typeId, value);
        if (!result.valid) {
            throw new Error("Generated " + typeId + " failed validation: " + result.message + " (" + value + ")");
        }
        return { value: result.formatted || value, raw: value, result: result };
    }

    var api = {
        TYPES: TYPES,
        TYPE_BY_ID: TYPE_BY_ID,
        EIN_PREFIXES: EIN_PREFIXES,
        countries: countries,
        generate: generate,
        validate: validate,
        generateValid: generateValid
    };
    root.TaxIdTool = api;

    function onReady(fn) {
        if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", fn);
        else fn();
    }

    function el(id) {
        return document.getElementById(id);
    }

    function setText(node, text) {
        if (node) node.textContent = text;
    }

    function copyText(text) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            return navigator.clipboard.writeText(text);
        }
        var ta = document.createElement("textarea");
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
        return Promise.resolve();
    }

    onReady(function () {
        if (!el("tax-generate-panel") && !el("ein-results")) return;

        var countrySel = el("tax-country");
        var typeSel = el("tax-type");
        var countSel = el("tax-count");
        var resultsBox = el("tax-results");
        var validateInput = el("tax-validate-input");
        var validateOut = el("tax-validate-result");
        var countryList = el("tax-country-cloud");
        var modeTabs = document.querySelectorAll(".tool-mode-tabs button");
        var generatePanel = el("tax-generate-panel");
        var validatePanel = el("tax-validate-panel");

        function typesFor(country) {
            return TYPES.filter(function (t) { return t.country === country; });
        }

        function fillCountries() {
            if (!countrySel) return;
            countrySel.innerHTML = "";
            countries().forEach(function (c) {
                var opt = document.createElement("option");
                opt.value = c.code;
                opt.textContent = c.name;
                countrySel.appendChild(opt);
            });
            countrySel.value = "US";
        }

        function fillTypes() {
            if (!typeSel || !countrySel) return;
            typeSel.innerHTML = "";
            typesFor(countrySel.value).forEach(function (t) {
                var opt = document.createElement("option");
                opt.value = t.id;
                opt.textContent = t.fullName;
                typeSel.appendChild(opt);
            });
            var note = el("tax-type-note");
            updateNote();
            if (note) typeSel.addEventListener("change", updateNote);
        }

        function updateNote() {
            var note = el("tax-type-note");
            var t = TYPE_BY_ID[typeSel && typeSel.value];
            if (note) setText(note, t ? t.notes : "");
        }

        function renderResults(items) {
            if (!resultsBox) return;
            if (!items.length) {
                resultsBox.innerHTML = "";
                return;
            }
            var rows = items.map(function (item, i) {
                return "<tr><td>" + (i + 1) + "</td><td class=\"mono\">" + item.value.replace(/&/g, "&amp;") + "</td><td>" + item.result.message.replace(/&/g, "&amp;") + "</td><td><button type=\"button\" class=\"btn\" data-copy=\"" + item.value.replace(/"/g, "&quot;") + "\">Copy</button></td></tr>";
            }).join("");
            resultsBox.innerHTML = "<div class=\"tool-actions\" style=\"margin-bottom:.75rem\"><button type=\"button\" class=\"primary\" id=\"tax-copy-all\">Copy all</button><button type=\"button\" id=\"tax-export-csv\">Export CSV</button><button type=\"button\" id=\"tax-export-json\">Export JSON</button></div><div style=\"overflow:auto\"><table class=\"result-table\"><thead><tr><th>#</th><th>Tax ID</th><th>Validator</th><th></th></tr></thead><tbody>" + rows + "</tbody></table></div>";
            resultsBox._items = items;
        }

        function doGenerate() {
            var id = typeSel.value;
            var n = Math.max(1, Math.min(100, parseInt(countSel.value, 10) || 1));
            var items = [];
            for (var i = 0; i < n; i += 1) items.push(generateValid(id));
            renderResults(items);
        }

        function showValidation(typeId, value) {
            if (!validateOut) return;
            if (!String(value || "").trim()) {
                validateOut.className = "id-result";
                validateOut.hidden = true;
                return;
            }
            var r = validate(typeId, value);
            validateOut.hidden = false;
            validateOut.className = "id-result " + (r.valid ? "is-valid" : "is-invalid");
            validateOut.innerHTML = "<div class=\"id-result-mark\" aria-hidden=\"true\">" + (r.valid ? "✓" : "×") + "</div><div><h3>" + (r.valid ? "Valid " + TYPE_BY_ID[typeId].fullName : "Not valid") + "</h3><p>" + r.message + (r.formatted ? " Formatted as " + r.formatted + "." : "") + "</p></div>";
        }

        function setMode(mode) {
            modeTabs.forEach(function (btn) {
                btn.setAttribute("aria-selected", btn.getAttribute("data-mode") === mode ? "true" : "false");
            });
            if (generatePanel) generatePanel.hidden = mode !== "generate";
            if (validatePanel) validatePanel.hidden = mode !== "validate";
        }

        if (countrySel) {
            fillCountries();
            fillTypes();
            countrySel.addEventListener("change", fillTypes);
        }
        if (typeSel) typeSel.addEventListener("change", updateNote);

        var genBtn = el("tax-generate");
        if (genBtn) genBtn.addEventListener("click", doGenerate);

        modeTabs.forEach(function (btn) {
            btn.addEventListener("click", function () { setMode(btn.getAttribute("data-mode")); });
        });

        if (validateInput) {
            ["input", "change"].forEach(function (ev) {
                validateInput.addEventListener(ev, function () {
                    showValidation(typeSel.value, validateInput.value);
                });
            });
        }
        var loadRandom = el("tax-load-random");
        if (loadRandom) {
            loadRandom.addEventListener("click", function () {
                var item = generateValid(typeSel.value);
                validateInput.value = item.value;
                showValidation(typeSel.value, item.value);
            });
        }

        if (resultsBox) {
            resultsBox.addEventListener("click", function (ev) {
                var btn = ev.target.closest("button");
                if (!btn) return;
                if (btn.id === "tax-copy-all" && resultsBox._items) {
                    copyText(resultsBox._items.map(function (it) { return it.value; }).join("\n"));
                    return;
                }
                if (btn.id === "tax-export-csv" && resultsBox._items) {
                    var csv = "type,value,status\n" + resultsBox._items.map(function (it) {
                        return JSON.stringify(typeSel.value) + "," + JSON.stringify(it.value) + ",valid";
                    }).join("\n");
                    download("tax-ids.csv", csv, "text/csv");
                    return;
                }
                if (btn.id === "tax-export-json" && resultsBox._items) {
                    download("tax-ids.json", JSON.stringify(resultsBox._items.map(function (it) {
                        return { type: typeSel.value, value: it.value, valid: true };
                    }), null, 2), "application/json");
                    return;
                }
                if (btn.getAttribute("data-copy")) copyText(btn.getAttribute("data-copy"));
            });
        }

        function download(name, body, type) {
            var blob = new Blob([body], { type: type });
            var a = document.createElement("a");
            a.href = URL.createObjectURL(blob);
            a.download = name;
            a.click();
            setTimeout(function () { URL.revokeObjectURL(a.href); }, 500);
        }

        /* Dedicated random EIN generator */
        var einCount = el("ein-count");
        var einResults = el("ein-results");
        function renderEins(items) {
            if (!einResults) return;
            einResults._items = items;
            einResults.innerHTML = "<div class=\"tool-actions\" style=\"margin-bottom:.75rem\"><button type=\"button\" class=\"primary\" id=\"ein-copy-all\">Copy all</button><button type=\"button\" id=\"ein-export-csv\">Export CSV</button><button type=\"button\" id=\"ein-export-json\">Export JSON</button></div><div style=\"overflow:auto\"><table class=\"result-table\"><thead><tr><th>#</th><th>EIN</th><th>Prefix</th><th>Validator</th><th></th></tr></thead><tbody>" +
                items.map(function (item, i) {
                    var prefix = onlyDigits(item.value).slice(0, 2);
                    return "<tr><td>" + (i + 1) + "</td><td class=\"mono\">" + item.value + "</td><td class=\"mono\">" + prefix + "</td><td>" + item.result.message + "</td><td><button type=\"button\" data-copy=\"" + item.value + "\">Copy</button></td></tr>";
                }).join("") + "</tbody></table></div>";
        }
        function doEins() {
            var n = Math.max(1, Math.min(100, parseInt(einCount && einCount.value, 10) || 10));
            var items = [];
            for (var i = 0; i < n; i += 1) items.push(generateValid("us-ein"));
            renderEins(items);
        }
        var einBtn = el("ein-generate");
        if (einBtn) einBtn.addEventListener("click", doEins);
        if (einResults) {
            einResults.addEventListener("click", function (ev) {
                var btn = ev.target.closest("button");
                if (!btn) return;
                if (btn.id === "ein-copy-all" && einResults._items) {
                    copyText(einResults._items.map(function (it) { return it.value; }).join("\n"));
                    return;
                }
                if (btn.id === "ein-export-csv" && einResults._items) {
                    download("random-eins.csv", "ein,prefix,valid\n" + einResults._items.map(function (it) {
                        return it.value + "," + onlyDigits(it.value).slice(0, 2) + ",true";
                    }).join("\n"), "text/csv");
                    return;
                }
                if (btn.id === "ein-export-json" && einResults._items) {
                    download("random-eins.json", JSON.stringify(einResults._items.map(function (it) {
                        return { ein: it.value, prefix: onlyDigits(it.value).slice(0, 2), valid: true };
                    }), null, 2), "application/json");
                    return;
                }
                if (btn.getAttribute("data-copy")) copyText(btn.getAttribute("data-copy"));
            });
        }
        if (einBtn) doEins();

        if (countryList) {
            countries().forEach(function (c) {
                var btn = document.createElement("button");
                btn.type = "button";
                btn.textContent = c.name + " (" + c.types.map(function (t) { return t.name; }).join(", ") + ")";
                btn.addEventListener("click", function () {
                    countrySel.value = c.code;
                    fillTypes();
                    setMode("generate");
                    countrySel.scrollIntoView({ behavior: "smooth", block: "center" });
                });
                countryList.appendChild(btn);
            });
        }

        var hash = (location.hash || "").replace("#", "");
        if (hash === "ein" || hash === "random-ein-generator") {
            var section = el("random-ein-generator");
            if (section) section.scrollIntoView();
        }

        if (genBtn) doGenerate();
    });
})(typeof window !== "undefined" ? window : globalThis);
