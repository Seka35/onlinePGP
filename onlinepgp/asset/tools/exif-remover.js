/*
 * OnlinePGP EXIF Viewer and Metadata Remover
 * Analyzes and cleans JPEG, PNG and WebP files locally in the browser. Nothing is uploaded.
 *
 * analyze(bytes) lists every metadata field found (EXIF, GPS, XMP, IPTC, PNG text, comments, thumbnail).
 * clean(bytes, options) removes metadata without re-encoding the image:
 *   mode "all"  removes everything (optionally keeping the orientation flag)
 *   mode "gps"  removes only the GPS location (EXIF and XMP), everything else is untouched
 *   mode "keep" keeps the selected groups (camera, datetime, tech, software, author)
 * JPEG only: options.edits can write DateTimeOriginal, Artist, Copyright and ImageDescription into a fresh EXIF block.
 */
(function (root) {
    'use strict';

    var MAX_FILE_BYTES = 50 * 1024 * 1024;
    var MAX_FILES = 50;

    /* ---------- byte helpers ---------- */

    function str(b, off, len) {
        var s = '';
        for (var i = 0; i < len && off + i < b.length; i++) s += String.fromCharCode(b[off + i]);
        return s;
    }
    function u16be(b, o) { return (b[o] << 8) | b[o + 1]; }
    function u32be(b, o) { return ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3]; }
    function u32le(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + ((b[o + 3] << 24) >>> 0); }
    function rd16(a, o, le) { return le ? (a[o] | (a[o + 1] << 8)) : ((a[o] << 8) | a[o + 1]); }
    function rd32(a, o, le) { return le ? u32le(a, o) : u32be(a, o); }
    function wr16(a, o, v, le) { if (le) { a[o] = v & 255; a[o + 1] = (v >> 8) & 255; } else { a[o] = (v >> 8) & 255; a[o + 1] = v & 255; } }
    function wr32(a, o, v, le) {
        if (le) { a[o] = v & 255; a[o + 1] = (v >>> 8) & 255; a[o + 2] = (v >>> 16) & 255; a[o + 3] = (v >>> 24) & 255; }
        else { a[o] = (v >>> 24) & 255; a[o + 1] = (v >>> 16) & 255; a[o + 2] = (v >>> 8) & 255; a[o + 3] = v & 255; }
    }
    function concat(parts) {
        var n = 0, i;
        for (i = 0; i < parts.length; i++) n += parts[i].length;
        var out = new Uint8Array(n), p = 0;
        for (i = 0; i < parts.length; i++) { out.set(parts[i], p); p += parts[i].length; }
        return out;
    }
    function bytesOf(s) { return new TextEncoder().encode(s); }
    function textOf(b) {
        try { return new TextDecoder('utf-8', { fatal: true }).decode(b); }
        catch (e) { return str(b, 0, b.length); }
    }
    function pad2(n) { return n + (n & 1); }
    function two(n) { return (n < 10 ? '0' : '') + n; }
    function fail(code, msg) { var e = new Error(msg); e.code = code; return e; }

    function detect(b) {
        if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpeg';
        if (b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'png';
        if (b.length > 12 && str(b, 0, 4) === 'RIFF' && str(b, 8, 4) === 'WEBP') return 'webp';
        if (b.length > 12 && str(b, 4, 4) === 'ftyp' && /^(heic|heix|hevc|hevx|mif1|msf1|avif)/.test(str(b, 8, 4))) return 'heic';
        return null;
    }

    /* ---------- tag dictionaries ---------- */

    var N_IFD0 = { 0x0100: 'ImageWidth', 0x0101: 'ImageHeight', 0x0102: 'BitsPerSample', 0x0103: 'Compression', 0x0106: 'PhotometricInterpretation', 0x010e: 'ImageDescription', 0x010f: 'Make', 0x0110: 'Model', 0x0111: 'StripOffsets', 0x0112: 'Orientation', 0x0115: 'SamplesPerPixel', 0x0116: 'RowsPerStrip', 0x0117: 'StripByteCounts', 0x011a: 'XResolution', 0x011b: 'YResolution', 0x011c: 'PlanarConfiguration', 0x0128: 'ResolutionUnit', 0x0131: 'Software', 0x0132: 'ModifyDate', 0x013b: 'Artist', 0x013c: 'HostComputer', 0x014a: 'SubIFD', 0x0201: 'ThumbnailOffset', 0x0202: 'ThumbnailLength', 0x0213: 'YCbCrPositioning', 0x02bc: 'XMP', 0x8298: 'Copyright', 0x83bb: 'IPTC-NAA', 0x8649: 'PhotoshopSettings', 0x8769: 'ExifOffset', 0x8773: 'ICC_Profile', 0x8825: 'GPSInfo', 0xc4a5: 'PrintIM', 0xc614: 'UniqueCameraModel' };
    var N_EXIF = { 0x829a: 'ExposureTime', 0x829d: 'FNumber', 0x8822: 'ExposureProgram', 0x8824: 'SpectralSensitivity', 0x8827: 'ISO', 0x8830: 'SensitivityType', 0x8832: 'RecommendedExposureIndex', 0x9000: 'ExifVersion', 0x9003: 'DateTimeOriginal', 0x9004: 'CreateDate', 0x9010: 'OffsetTime', 0x9011: 'OffsetTimeOriginal', 0x9012: 'OffsetTimeDigitized', 0x9101: 'ComponentsConfiguration', 0x9102: 'CompressedBitsPerPixel', 0x9201: 'ShutterSpeedValue', 0x9202: 'ApertureValue', 0x9203: 'BrightnessValue', 0x9204: 'ExposureCompensation', 0x9205: 'MaxApertureValue', 0x9206: 'SubjectDistance', 0x9207: 'MeteringMode', 0x9208: 'LightSource', 0x9209: 'Flash', 0x920a: 'FocalLength', 0x9214: 'SubjectArea', 0x927c: 'MakerNote', 0x9286: 'UserComment', 0x9290: 'SubSecTime', 0x9291: 'SubSecTimeOriginal', 0x9292: 'SubSecTimeDigitized', 0xa000: 'FlashpixVersion', 0xa001: 'ColorSpace', 0xa002: 'ExifImageWidth', 0xa003: 'ExifImageHeight', 0xa005: 'InteropOffset', 0xa20e: 'FocalPlaneXResolution', 0xa20f: 'FocalPlaneYResolution', 0xa210: 'FocalPlaneResolutionUnit', 0xa217: 'SensingMethod', 0xa300: 'FileSource', 0xa301: 'SceneType', 0xa401: 'CustomRendered', 0xa402: 'ExposureMode', 0xa403: 'WhiteBalance', 0xa404: 'DigitalZoomRatio', 0xa405: 'FocalLengthIn35mmFormat', 0xa406: 'SceneCaptureType', 0xa407: 'GainControl', 0xa408: 'Contrast', 0xa409: 'Saturation', 0xa40a: 'Sharpness', 0xa40c: 'SubjectDistanceRange', 0xa420: 'ImageUniqueID', 0xa430: 'OwnerName', 0xa431: 'BodySerialNumber', 0xa432: 'LensInfo', 0xa433: 'LensMake', 0xa434: 'LensModel', 0xa435: 'LensSerialNumber', 0xa460: 'CompositeImage', 0xa500: 'Gamma' };
    var N_GPS = ['GPSVersionID', 'GPSLatitudeRef', 'GPSLatitude', 'GPSLongitudeRef', 'GPSLongitude', 'GPSAltitudeRef', 'GPSAltitude', 'GPSTimeStamp', 'GPSSatellites', 'GPSStatus', 'GPSMeasureMode', 'GPSDOP', 'GPSSpeedRef', 'GPSSpeed', 'GPSTrackRef', 'GPSTrack', 'GPSImgDirectionRef', 'GPSImgDirection', 'GPSMapDatum', 'GPSDestLatitudeRef', 'GPSDestLatitude', 'GPSDestLongitudeRef', 'GPSDestLongitude', 'GPSDestBearingRef', 'GPSDestBearing', 'GPSDestDistanceRef', 'GPSDestDistance', 'GPSProcessingMethod', 'GPSAreaInformation', 'GPSDateStamp', 'GPSDifferential', 'GPSHPositioningError'];
    var N_INTEROP = { 1: 'InteropIndex', 2: 'InteropVersion' };

    function tagName(ifd, tag) {
        if (ifd === 'gps') return N_GPS[tag] || 'GPS tag';
        if (ifd === 'exif') return N_EXIF[tag] || N_IFD0[tag] || 'Unknown tag';
        if (ifd === 'interop') return N_INTEROP[tag] || 'Unknown tag';
        return N_IFD0[tag] || 'Unknown tag';
    }

    var ORIENT = { 1: 'Normal', 2: 'Mirrored', 3: 'Rotated 180 degrees', 4: 'Mirrored vertically', 5: 'Mirrored, rotated 270 degrees', 6: 'Rotated 90 degrees clockwise', 7: 'Mirrored, rotated 90 degrees', 8: 'Rotated 270 degrees' };
    var PROGRAMS = { 0: 'Not defined', 1: 'Manual', 2: 'Program', 3: 'Aperture priority', 4: 'Shutter priority', 5: 'Creative', 6: 'Action', 7: 'Portrait', 8: 'Landscape' };
    var METERING = { 0: 'Unknown', 1: 'Average', 2: 'Center weighted', 3: 'Spot', 4: 'Multi spot', 5: 'Pattern', 6: 'Partial', 255: 'Other' };

    /* ---------- group assignment (used for display and for "keep" mode) ---------- */

    var G_IFD0 = { 0x010f: 'camera', 0x0110: 'camera', 0x0131: 'software', 0x013c: 'software', 0x0132: 'datetime', 0x010e: 'author', 0x013b: 'author', 0x8298: 'author', 0x011a: 'tech', 0x011b: 'tech', 0x0128: 'tech', 0x0213: 'tech', 0x0112: 'orientation' };
    var G_EXIF = { 0x9286: 'author', 0x927c: 'makernote' };
    [0x9003, 0x9004, 0x9010, 0x9011, 0x9012, 0x9290, 0x9291, 0x9292].forEach(function (t) { G_EXIF[t] = 'datetime'; });
    [0xa430, 0xa431, 0xa432, 0xa433, 0xa434, 0xa435].forEach(function (t) { G_EXIF[t] = 'camera'; });
    [0x829a, 0x829d, 0x8822, 0x8824, 0x8827, 0x8830, 0x8832, 0x9000, 0x9101, 0x9102, 0x9201, 0x9202, 0x9203, 0x9204, 0x9205, 0x9206, 0x9207, 0x9208, 0x9209, 0x920a, 0x9214, 0xa000, 0xa001, 0xa002, 0xa003, 0xa20e, 0xa20f, 0xa210, 0xa217, 0xa300, 0xa301, 0xa401, 0xa402, 0xa403, 0xa404, 0xa405, 0xa406, 0xa407, 0xa408, 0xa409, 0xa40a, 0xa40c, 0xa460, 0xa500].forEach(function (t) { G_EXIF[t] = 'tech'; });
    var SENSITIVE = { 0xa430: 1, 0xa431: 1, 0xa435: 1, 0xa420: 1 };
    var POINTERS = { 0x8769: 1, 0x8825: 1, 0xa005: 1, 0x014a: 1 };
    var TIFF_ONLY = { 0x0111: 1, 0x0117: 1, 0x0201: 1, 0x0202: 1, 0x02bc: 1, 0x83bb: 1, 0x8649: 1, 0x8773: 1 };

    function groupOf(ifd, tag) {
        if (ifd === 'gps') return 'gps';
        if (ifd === 'ifd1') return 'thumbnail';
        if (ifd === 'exif') return G_EXIF[tag] || 'other';
        if (ifd === 'ifd0') return G_IFD0[tag] || 'other';
        return 'other';
    }

    /* ---------- TIFF model ---------- */

    var TYPE_SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8 };

    function parseTiffModel(t) {
        if (!t || t.length < 8) return null;
        var le = t[0] === 0x49 && t[1] === 0x49;
        if (!le && !(t[0] === 0x4d && t[1] === 0x4d)) return null;
        if (rd16(t, 2, le) !== 42) return null;
        var seen = {};

        function readIfd(off) {
            var res = { entries: {}, next: 0, off: off };
            if (!off || off + 2 > t.length || seen[off]) return res;
            seen[off] = true;
            var n = rd16(t, off, le);
            if (n > 2000) return res;
            for (var i = 0; i < n; i++) {
                var e = off + 2 + i * 12;
                if (e + 12 > t.length) break;
                var tag = rd16(t, e, le), type = rd16(t, e + 2, le), count = rd32(t, e + 4, le);
                var unit = TYPE_SIZE[type];
                if (!unit) continue;
                var size = unit * count;
                var vo = size <= 4 ? e + 8 : rd32(t, e + 8, le);
                if (size > 4 * 1024 * 1024 || vo + size > t.length) continue;
                res.entries[tag] = { tag: tag, type: type, count: count, raw: t.slice(vo, vo + size) };
            }
            var nx = off + 2 + n * 12;
            res.next = nx + 4 <= t.length ? rd32(t, nx, le) : 0;
            return res;
        }
        function ptr(entry) { return entry && entry.raw.length >= 4 ? rd32(entry.raw, 0, le) : 0; }

        var i0 = readIfd(rd32(t, 4, le));
        var model = { le: le, ifd0: i0.entries, exif: {}, gps: {}, interop: {}, ifd1: {}, thumb: null };
        if (i0.entries[0x8769]) {
            var ex = readIfd(ptr(i0.entries[0x8769]));
            model.exif = ex.entries;
            if (ex.entries[0xa005]) model.interop = readIfd(ptr(ex.entries[0xa005])).entries;
        }
        if (i0.entries[0x8825]) model.gps = readIfd(ptr(i0.entries[0x8825])).entries;
        if (i0.next) {
            model.ifd1 = readIfd(i0.next).entries;
            var o = ptr(model.ifd1[0x0201]), l = ptr(model.ifd1[0x0202]);
            if (o && l && o + l <= t.length) model.thumb = t.slice(o, o + l);
        }
        return model;
    }

    function decodeNums(entry, le) {
        var a = entry.raw, c = entry.count, out = [], i;
        var dv = new DataView(a.buffer, a.byteOffset, a.byteLength);
        for (i = 0; i < Math.min(c, 64); i++) {
            var t = entry.type;
            if (t === 1 || t === 7) out.push(a[i]);
            else if (t === 6) out.push(a[i] > 127 ? a[i] - 256 : a[i]);
            else if (t === 3) out.push(rd16(a, i * 2, le));
            else if (t === 8) { var v = rd16(a, i * 2, le); out.push(v > 32767 ? v - 65536 : v); }
            else if (t === 4) out.push(rd32(a, i * 4, le));
            else if (t === 9) { var s = rd32(a, i * 4, le); out.push(s > 0x7fffffff ? s - 0x100000000 : s); }
            else if (t === 5) { var d = rd32(a, i * 8 + 4, le); out.push(d ? rd32(a, i * 8, le) / d : 0); }
            else if (t === 10) { var d2 = rd32(a, i * 8 + 4, le); var n2 = rd32(a, i * 8, le); if (n2 > 0x7fffffff) n2 -= 0x100000000; if (d2 > 0x7fffffff) d2 -= 0x100000000; out.push(d2 ? n2 / d2 : 0); }
            else if (t === 11) out.push(dv.getFloat32(i * 4, le));
            else if (t === 12) out.push(dv.getFloat64(i * 8, le));
        }
        return out;
    }

    function decodeAscii(entry) {
        var a = entry.raw, n = a.length;
        while (n > 0 && a[n - 1] === 0) n--;
        return textOf(a.subarray(0, n)).trim();
    }

    function round(v) { return typeof v === 'number' ? (Math.round(v * 10000) / 10000) : v; }

    function dmsText(a) { return a.length >= 3 ? Math.floor(a[0]) + ' deg ' + Math.floor(a[1]) + "' " + (Math.round(a[2] * 100) / 100) + '"' : a.join(', '); }

    function formatEntry(ifd, entry, le) {
        var tag = entry.tag;
        if (entry.type === 2) return decodeAscii(entry);
        if (entry.type === 7) {
            var a = entry.raw;
            if (ifd === 'exif' && (tag === 0x9000 || tag === 0xa000)) return str(a, 0, a.length);
            if (ifd === 'interop' && tag === 2) return str(a, 0, a.length);
            if (ifd === 'gps' && tag === 0) return Array.prototype.join.call(a, '.');
            if (ifd === 'exif' && tag === 0x9101) return Array.prototype.map.call(a, function (v) { return ['-', 'Y', 'Cb', 'Cr', 'R', 'G', 'B'][v] || v; }).join(', ');
            if (ifd === 'exif' && tag === 0x9286) {
                var body = a.subarray(8);
                var n = body.length; while (n > 0 && body[n - 1] === 0) n--;
                return textOf(body.subarray(0, n)).trim();
            }
            if (ifd === 'exif' && (tag === 0xa300 || tag === 0xa301)) return a.length === 1 ? String(a[0]) : '(' + a.length + ' bytes)';
            if (a.length <= 16 && ifd !== 'exif') return Array.prototype.join.call(a, ' ');
            return '(' + a.length + ' bytes of binary data)';
        }
        var nums = decodeNums(entry, le);
        if (!nums.length) return '';
        var v = nums[0];
        if (ifd === 'ifd0' || ifd === 'ifd1') {
            if (tag === 0x0112) return (ORIENT[v] || String(v)) + ' (' + v + ')';
            if (tag === 0x0128) return { 1: 'None', 2: 'inches', 3: 'cm' }[v] || String(v);
            if (tag === 0x0213) return { 1: 'Centered', 2: 'Co-sited' }[v] || String(v);
        }
        if (ifd === 'exif') {
            if (tag === 0x829a) return (v >= 1 ? round(v) : '1/' + Math.round(1 / v)) + ' s';
            if (tag === 0x829d) return 'f/' + (Math.round(v * 10) / 10);
            if (tag === 0x920a) return (Math.round(v * 10) / 10) + ' mm';
            if (tag === 0xa405) return v + ' mm';
            if (tag === 0x8822) return PROGRAMS[v] || String(v);
            if (tag === 0x9207) return METERING[v] || String(v);
            if (tag === 0x9209) return ((v & 1) ? 'Flash fired' : 'Flash did not fire') + ' (' + v + ')';
            if (tag === 0xa001) return v === 1 ? 'sRGB' : (v === 65535 ? 'Uncalibrated' : String(v));
            if (tag === 0xa403) return v === 0 ? 'Auto' : 'Manual';
            if (tag === 0xa432) return nums.map(round).join(', ');
        }
        if (ifd === 'gps') {
            if (tag === 2 || tag === 4 || tag === 20 || tag === 22) return dmsText(nums);
            if (tag === 6) return round(v) + ' m';
            if (tag === 7) return nums.length >= 3 ? two(nums[0]) + ':' + two(nums[1]) + ':' + two(Math.floor(nums[2])) + ' UTC' : nums.join(':');
        }
        return nums.length === 1 ? String(round(v)) : nums.map(round).join(', ');
    }

    /* ---------- TIFF writer ---------- */

    function asciiEntry(tag, text) {
        var b = bytesOf(text);
        var raw = new Uint8Array(b.length + 1);
        raw.set(b, 0);
        return { tag: tag, type: 2, count: raw.length, raw: raw };
    }

    function ifdSize(entries) {
        var tags = Object.keys(entries), s = 2 + 12 * tags.length + 4;
        tags.forEach(function (k) { if (entries[k].raw.length > 4) s += pad2(entries[k].raw.length); });
        return s;
    }
    function nKeys(o) { return Object.keys(o).length; }

    function writeIfd(buf, base, entries, le) {
        var tags = Object.keys(entries).map(Number).sort(function (a, b) { return a - b; });
        wr16(buf, base, tags.length, le);
        var data = base + 2 + 12 * tags.length + 4;
        tags.forEach(function (tag, i) {
            var e = entries[tag], p = base + 2 + 12 * i;
            wr16(buf, p, tag, le); wr16(buf, p + 2, e.type, le); wr32(buf, p + 4, e.count, le);
            if (e.raw.length <= 4) buf.set(e.raw, p + 8);
            else { wr32(buf, p + 8, data, le); buf.set(e.raw, data); data += pad2(e.raw.length); }
        });
        wr32(buf, base + 2 + 12 * tags.length, 0, le);
    }

    function serializeTiff(le, ifd0, exif, gps) {
        var hasExif = nKeys(exif) > 0, hasGps = nKeys(gps) > 0;
        var top = {};
        Object.keys(ifd0).forEach(function (k) { top[k] = ifd0[k]; });
        function ptrEntry(tag) { return { tag: tag, type: 4, count: 1, raw: new Uint8Array(4) }; }
        if (hasExif) top[0x8769] = ptrEntry(0x8769);
        if (hasGps) top[0x8825] = ptrEntry(0x8825);
        if (!nKeys(top)) return null;
        var off0 = 8, offExif = off0 + ifdSize(top), offGps = offExif + (hasExif ? ifdSize(exif) : 0);
        var total = offGps + (hasGps ? ifdSize(gps) : 0);
        if (hasExif) wr32(top[0x8769].raw, 0, offExif, le);
        if (hasGps) wr32(top[0x8825].raw, 0, offGps, le);
        var buf = new Uint8Array(total);
        buf[0] = buf[1] = le ? 0x49 : 0x4d;
        wr16(buf, 2, 42, le); wr32(buf, 4, 8, le);
        writeIfd(buf, off0, top, le);
        if (hasExif) writeIfd(buf, offExif, exif, le);
        if (hasGps) writeIfd(buf, offGps, gps, le);
        return buf;
    }

    /* Remove the GPS IFD in place: nothing else moves, so MakerNote offsets stay valid. */
    function removeGpsInPlace(src) {
        var t = new Uint8Array(src);
        var model = parseTiffModel(t);
        if (!model) return t;
        var le = model.le, off = rd32(t, 4, le);
        if (off + 2 > t.length) return t;
        var n = rd16(t, off, le), idx = -1, i;
        for (i = 0; i < n; i++) if (rd16(t, off + 2 + i * 12, le) === 0x8825) { idx = i; break; }
        if (idx < 0) return t;
        var gpsOff = rd32(t, off + 2 + idx * 12 + 8, le);
        if (gpsOff + 2 <= t.length) {
            var gn = rd16(t, gpsOff, le);
            for (i = 0; i < gn; i++) {
                var e = gpsOff + 2 + i * 12;
                if (e + 12 > t.length) break;
                var size = (TYPE_SIZE[rd16(t, e + 2, le)] || 1) * rd32(t, e + 4, le);
                if (size > 4) { var vo = rd32(t, e + 8, le); if (vo + size <= t.length) t.fill(0, vo, vo + size); }
            }
            t.fill(0, gpsOff, Math.min(t.length, gpsOff + 2 + gn * 12 + 4));
        }
        var base = off + 2;
        for (i = idx; i < n - 1; i++) t.copyWithin(base + i * 12, base + (i + 1) * 12, base + (i + 2) * 12);
        var nextAt = base + n * 12, newNext = base + (n - 1) * 12;
        t.copyWithin(newNext, nextAt, nextAt + 4);
        t.fill(0, newNext + 4, newNext + 16);
        wr16(t, off, n - 1, le);
        return t;
    }

    /* ---------- entry selection for rebuilt EXIF ---------- */

    function selectEntries(model, opts) {
        var mode = opts.mode || 'all', keep = opts.keep || {};
        var out = { ifd0: {}, exif: {}, gps: {} };
        var keepOri = mode !== 'all' || opts.keepOrientation !== false;
        var ori = model.ifd0[0x0112];
        if (keepOri && ori) out.ifd0[0x0112] = ori;
        if (mode === 'keep') {
            Object.keys(model.ifd0).forEach(function (k) {
                var g = G_IFD0[k];
                if (g && g !== 'orientation' && keep[g]) out.ifd0[k] = model.ifd0[k];
            });
            Object.keys(model.exif).forEach(function (k) {
                var g = G_EXIF[k];
                if (g && g !== 'makernote' && keep[g]) out.exif[k] = model.exif[k];
            });
        } else if (mode === 'gps') {
            Object.keys(model.ifd0).forEach(function (k) { if (!POINTERS[k] && !TIFF_ONLY[k]) out.ifd0[k] = model.ifd0[k]; });
            Object.keys(model.exif).forEach(function (k) { if (!POINTERS[k] && +k !== 0x927c) out.exif[k] = model.exif[k]; });
        }
        return out;
    }

    function dateText(v) { return /^\d{4}:\d{2}:\d{2} \d{2}:\d{2}:\d{2}$/.test(v) ? v : null; }

    function applyEdits(sel, edits) {
        if (!edits) return;
        function set(bucket, tag, value) {
            if (value === undefined) return;
            if (value === '') delete bucket[tag]; else bucket[tag] = asciiEntry(tag, value);
        }
        if (edits.dateTimeOriginal !== undefined) {
            var d = edits.dateTimeOriginal === '' ? '' : dateText(edits.dateTimeOriginal);
            if (d === null) throw fail('BAD_DATE', 'Use the format YYYY:MM:DD HH:MM:SS for the date.');
            set(sel.exif, 0x9003, d); set(sel.exif, 0x9004, d); set(sel.ifd0, 0x0132, d);
        }
        set(sel.ifd0, 0x013b, edits.artist);
        set(sel.ifd0, 0x8298, edits.copyright);
        set(sel.ifd0, 0x010e, edits.description);
    }

    function hasEdits(edits) {
        return !!edits && ['dateTimeOriginal', 'artist', 'copyright', 'description'].some(function (k) { return edits[k] !== undefined; });
    }

    function buildExifTiff(model, opts, allowEdits) {
        var le = model ? model.le : false;
        var sel = model ? selectEntries(model, opts) : { ifd0: {}, exif: {}, gps: {} };
        if (allowEdits) applyEdits(sel, opts.edits);
        if (nKeys(sel.exif) && !sel.exif[0x9000]) sel.exif[0x9000] = { tag: 0x9000, type: 7, count: 4, raw: bytesOf('0232') };
        return serializeTiff(le, sel.ifd0, sel.exif, sel.gps);
    }

    /* ---------- XMP, IPTC, ICC helpers ---------- */

    function unesc(s) { return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&'); }

    function xmpGet(s, name) {
        var m = new RegExp('[A-Za-z0-9]+:' + name + '="([^"]*)"').exec(s);
        if (m) return unesc(m[1]);
        m = new RegExp('<([A-Za-z0-9]+):' + name + '(?:\\s[^>]*)?>([\\s\\S]*?)</\\1:' + name + '>').exec(s);
        if (!m) return '';
        var lis = [];
        m[2].replace(/<rdf:li[^>]*>([\s\S]*?)<\/rdf:li>/g, function (_, v) { lis.push(v.replace(/<[^>]+>/g, '').trim()); return ''; });
        return unesc((lis.length ? lis.join(', ') : m[2].replace(/<[^>]+>/g, '').trim()));
    }

    var XMP_FIELDS = [['CreatorTool', 'Editing software'], ['creator', 'Creator'], ['rights', 'Rights'], ['title', 'Title'], ['description', 'Description'], ['CreateDate', 'Created'], ['ModifyDate', 'Modified'], ['MetadataDate', 'Metadata date'], ['Make', 'Camera make'], ['Model', 'Camera model'], ['Location', 'Location'], ['City', 'City'], ['State', 'State or region'], ['Country', 'Country'], ['Rating', 'Rating'], ['Label', 'Label'], ['DocumentID', 'Document ID'], ['InstanceID', 'Instance ID'], ['GPSLatitude', 'GPS latitude'], ['GPSLongitude', 'GPS longitude']];

    function xmpSummary(s) {
        var out = [];
        XMP_FIELDS.forEach(function (f) { var v = xmpGet(s, f[0]); if (v) out.push({ label: f[1], value: v.slice(0, 300) }); });
        if (/<xmpMM:History/.test(s)) out.push({ label: 'Editing history', value: 'Present (list of edit steps)' });
        return out;
    }

    function xmpRows(s) {
        var rows = [], m, seen = {};
        var attr = /\s([A-Za-z0-9]+:[A-Za-z0-9]+)="([^"]*)"/g;
        while ((m = attr.exec(s)) && rows.length < 80) {
            if (/^(xmlns|rdf:about|x:xmptk)/.test(m[1]) || seen[m[1]]) continue;
            seen[m[1]] = 1; rows.push({ name: m[1], value: unesc(m[2]).slice(0, 300) });
        }
        var el = /<([A-Za-z0-9]+:[A-Za-z0-9]+)>([^<]{1,300})<\/\1>/g;
        while ((m = el.exec(s)) && rows.length < 80) {
            if (seen[m[1]]) continue;
            seen[m[1]] = 1; rows.push({ name: m[1], value: unesc(m[2]).trim() });
        }
        return rows;
    }

    function stripXmpGps(s) {
        // any XMP property whose name contains GPS (exif:GPSLatitude, Iptc4xmpExt:LocationShownGPSLatitude, ...)
        return s.replace(/\s+[A-Za-z0-9]+:[A-Za-z]*GPS[A-Za-z]*="[^"]*"/g, '').replace(/<([A-Za-z0-9]+:[A-Za-z]*GPS[A-Za-z]*)(?:\s[^>]*)?\/>/g, '').replace(/<([A-Za-z0-9]+:[A-Za-z]*GPS[A-Za-z]*)(?:\s[^>]*)?>[\s\S]*?<\/\1>/g, '');
    }

    function xmpGps(s) {
        function conv(v) {
            var m = /^(\d+),(\d+(?:\.\d+)?)(?:,(\d+(?:\.\d+)?))?([NSEW])$/.exec(v.trim());
            if (!m) return null;
            var d = +m[1] + (+m[2]) / 60 + (m[3] ? (+m[3]) / 3600 : 0);
            return (m[4] === 'S' || m[4] === 'W') ? -d : d;
        }
        var la = conv(xmpGet(s, 'GPSLatitude')), lo = conv(xmpGet(s, 'GPSLongitude'));
        return la !== null && lo !== null ? { lat: la, lon: lo } : null;
    }

    var IPTC_NAMES = { 5: 'Object name', 25: 'Keywords', 55: 'Date created', 60: 'Time created', 80: 'By-line (author)', 85: 'By-line title', 90: 'City', 92: 'Sub-location', 95: 'State or province', 101: 'Country', 105: 'Headline', 110: 'Credit', 115: 'Source', 116: 'Copyright notice', 120: 'Caption' };

    function parseIptc(app13) {
        var rows = [];
        if (str(app13, 0, 13) !== 'Photoshop 3.0') return rows;
        var p = 14;
        while (p + 12 <= app13.length && str(app13, p, 4) === '8BIM') {
            var id = u16be(app13, p + 4);
            var nl = app13[p + 6]; var q = p + 7 + nl; if ((nl + 1) & 1) q++;
            var size = u32be(app13, q); var d = q + 4;
            if (id === 0x0404) {
                var e = d, end = Math.min(app13.length, d + size);
                while (e + 5 <= end && app13[e] === 0x1c) {
                    var rec = app13[e + 1], set = app13[e + 2], len = u16be(app13, e + 3);
                    if (len & 0x8000) break;
                    if (rec === 2 && IPTC_NAMES[set]) rows.push({ label: IPTC_NAMES[set], value: textOf(app13.subarray(e + 5, e + 5 + len)).slice(0, 300) });
                    e += 5 + len;
                }
            }
            p = d + pad2(size);
        }
        // merge repeated keywords
        var kw = rows.filter(function (r) { return r.label === 'Keywords'; });
        if (kw.length > 1) {
            var merged = kw.map(function (r) { return r.value; }).join(', ');
            rows = rows.filter(function (r) { return r.label !== 'Keywords'; });
            rows.push({ label: 'Keywords', value: merged });
        }
        return rows;
    }

    function iccInfo(p) {
        if (!p || p.length < 132) return null;
        var info = { size: p.length, space: str(p, 16, 4).trim(), version: p[8] + '.' + (p[9] >> 4), desc: '' };
        var n = u32be(p, 128);
        for (var i = 0; i < n && i < 100; i++) {
            var o = 132 + i * 12;
            if (o + 12 > p.length) break;
            if (str(p, o, 4) !== 'desc') continue;
            var off = u32be(p, o + 4);
            if (off + 16 > p.length) break;
            var type = str(p, off, 4);
            if (type === 'desc') { var l = u32be(p, off + 8); info.desc = str(p, off + 12, Math.max(0, l - 1)); }
            else if (type === 'mluc' && u32be(p, off + 8) > 0) {
                var len = u32be(p, off + 20), so = u32be(p, off + 24), s = '';
                for (var k = 0; k + 1 < len && off + so + k + 1 < p.length; k += 2) s += String.fromCharCode(u16be(p, off + so + k));
                info.desc = s;
            }
        }
        return info;
    }

    function osmUrl(lat, lon) {
        return 'https://www.openstreetmap.org/?mlat=' + lat.toFixed(6) + '&mlon=' + lon.toFixed(6) + '#map=16/' + lat.toFixed(5) + '/' + lon.toFixed(5);
    }

    /* ---------- JPEG ---------- */

    function parseJpeg(b) {
        var r = { segs: [], scanStart: -1, scanEnd: b.length, trail: 0, sof: null };
        var p = 2;
        while (p + 4 <= b.length) {
            if (b[p] !== 0xff) break;
            var m = b[p + 1];
            if (m === 0xff) { p++; continue; }
            if (m === 0xd9) break;
            if ((m >= 0xd0 && m <= 0xd7) || m === 0x01) { p += 2; continue; }
            var len = u16be(b, p + 2);
            if (len < 2 || p + 2 + len > b.length) break;
            r.segs.push({ m: m, start: p, end: p + 2 + len, data: b.subarray(p + 4, p + 2 + len) });
            if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc && !r.sof) r.sof = { marker: m, precision: b[p + 4], height: u16be(b, p + 5), width: u16be(b, p + 7), comps: b[p + 9] };
            p += 2 + len;
            if (m === 0xda) {
                r.scanStart = p;
                var q = p;
                while (q + 1 < b.length && !(b[q] === 0xff && b[q + 1] === 0xd9)) q++;
                r.scanEnd = q + 1 < b.length ? q + 2 : b.length;
                r.trail = b.length - r.scanEnd;
                break;
            }
        }
        return r;
    }

    function classifyJpeg(seg) {
        var d = seg.data, m = seg.m;
        if (m === 0xe1) {
            if (str(d, 0, 6) === 'Exif\u0000\u0000') return 'exif';
            if (str(d, 0, 28) === 'http://ns.adobe.com/xap/1.0/') return 'xmp';
            if (str(d, 0, 34) === 'http://ns.adobe.com/xmp/extension/') return 'xmpext';
            return 'app1other';
        }
        if (m === 0xe2) { if (str(d, 0, 11) === 'ICC_PROFILE') return 'icc'; if (str(d, 0, 4) === 'MPF\u0000') return 'mpf'; return 'other'; }
        if (m === 0xed) return 'iptc';
        if (m === 0xfe) return 'com';
        if (m === 0xe0) return str(d, 0, 4) === 'JFXX' ? 'other' : 'jfif';
        if (m === 0xee) return 'adobe';
        if (m >= 0xe3 && m <= 0xef) return 'other';
        return 'keep';
    }

    var SEG_NAMES = { exif: 'EXIF', xmp: 'XMP', xmpext: 'Extended XMP', iptc: 'IPTC / Photoshop', com: 'Comment', mpf: 'MPF (extra images)', app1other: 'APP1 (other)', other: 'Application data' };

    function makeSegment(marker, payload) {
        var len = payload.length + 2;
        if (len > 65535) throw fail('TOO_LARGE', 'Metadata block too large.');
        var out = new Uint8Array(len + 2);
        out[0] = 0xff; out[1] = marker; out[2] = len >> 8; out[3] = len & 255;
        out.set(payload, 4);
        return out;
    }
    function exifSegment(tiff) { return makeSegment(0xe1, concat([bytesOf('Exif\u0000\u0000'), tiff])); }

    function jpegContext(b) {
        var j = parseJpeg(b);
        var ctx = { format: 'JPEG', j: j, tiffs: [], xmps: [], iptc: [], comments: [], blocks: [], icc: [], jfif: null };
        j.segs.forEach(function (seg) {
            var type = classifyJpeg(seg), d = seg.data;
            if (type === 'exif') ctx.tiffs.push(d.subarray(6));
            else if (type === 'xmp') ctx.xmps.push(textOf(d.subarray(29)));
            else if (type === 'iptc') ctx.iptc.push(d);
            else if (type === 'com') ctx.comments.push(textOf(d).replace(/\u0000+$/, '').slice(0, 300));
            else if (type === 'icc') ctx.icc.push({ seq: d[12], data: d.subarray(14) });
            else if (type === 'jfif') ctx.jfif = d;
            if (SEG_NAMES[type]) ctx.blocks.push({ name: SEG_NAMES[type], size: seg.end - seg.start });
        });
        if (j.trail > 0) ctx.blocks.push({ name: 'Data after end of image', size: j.trail });
        return ctx;
    }

    function cleanJpeg(b, opts) {
        var ctx = jpegContext(b), j = ctx.j, mode = opts.mode || 'all', keep = opts.keep || {};
        if (j.scanStart < 0) throw fail('BAD_JPEG', 'This JPEG file looks damaged.');
        var model = ctx.tiffs.length ? parseTiffModel(ctx.tiffs[0]) : null;
        var edited = hasEdits(opts.edits);
        var newExif = null;
        if (mode === 'gps' && !edited) {
            if (ctx.tiffs.length) newExif = exifSegment(removeGpsInPlace(ctx.tiffs[0]));
        } else {
            var tiff = buildExifTiff(model, opts, true);
            if (tiff) newExif = exifSegment(tiff);
        }
        var parts = [b.subarray(0, 2)], emitted = false;
        function emit() { if (!emitted) { emitted = true; if (newExif) parts.push(newExif); } }
        j.segs.forEach(function (seg) {
            var type = classifyJpeg(seg), seg_b = b.subarray(seg.start, seg.end), d = seg.data;
            if (type === 'exif') { emit(); return; }
            if (seg.m !== 0xe0) emit();
            var keepIt = true;
            if (type === 'xmp') {
                if (mode === 'all' || (mode === 'keep' && !keep.software)) keepIt = false;
                else if (mode !== 'all') {
                    var x = textOf(d.subarray(29)), y = stripXmpGps(x);
                    if (y !== x) { seg_b = makeSegment(0xe1, concat([d.subarray(0, 29), bytesOf(y)])); }
                }
            } else if (type === 'xmpext') keepIt = mode === 'gps';
            else if (type === 'iptc' || type === 'com') keepIt = mode === 'gps' || (mode === 'keep' && !!keep.author);
            else if (type === 'mpf' || type === 'app1other' || type === 'other') keepIt = mode === 'gps';
            if (keepIt) parts.push(seg_b);
        });
        emit();
        parts.push(b.subarray(j.scanStart, mode === 'gps' ? b.length : j.scanEnd));
        return concat(parts);
    }

    /* ---------- PNG ---------- */

    var CRC = null;
    function crc32(bytes, start, end) {
        if (!CRC) {
            CRC = new Uint32Array(256);
            for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; CRC[n] = c >>> 0; }
        }
        var crc = 0xffffffff;
        for (var i = start || 0, e = end === undefined ? bytes.length : end; i < e; i++) crc = CRC[(crc ^ bytes[i]) & 255] ^ (crc >>> 8);
        return (crc ^ 0xffffffff) >>> 0;
    }

    function pngChunk(type, data) {
        var out = new Uint8Array(12 + data.length);
        wr32(out, 0, data.length, false);
        out.set(bytesOf(type), 4);
        out.set(data, 8);
        wr32(out, 8 + data.length, crc32(out, 4, 8 + data.length), false);
        return out;
    }

    var PNG_META = { tEXt: 1, iTXt: 1, zTXt: 1, eXIf: 1, tIME: 1 };

    function pngContext(b) {
        var ctx = { format: 'PNG', chunks: [], tiffs: [], xmps: [], texts: [], blocks: [], icc: null, time: null, ihdr: null, srgb: false, gama: null, phys: null, trail: 0 };
        var p = 8;
        while (p + 12 <= b.length) {
            var len = u32be(b, p), type = str(b, p + 4, 4);
            if (p + 12 + len > b.length) break;
            var data = b.subarray(p + 8, p + 8 + len);
            ctx.chunks.push({ type: type, start: p, end: p + 12 + len, data: data });
            if (type === 'IHDR') ctx.ihdr = { width: u32be(data, 0), height: u32be(data, 4), depth: data[8], colorType: data[9], interlace: data[12] };
            else if (type === 'sRGB') ctx.srgb = true;
            else if (type === 'gAMA') ctx.gama = u32be(data, 0) / 100000;
            else if (type === 'pHYs') ctx.phys = { x: u32be(data, 0), y: u32be(data, 4), unit: data[8] };
            else if (type === 'iCCP') { var z = data.indexOf(0); ctx.iccName = str(data, 0, z); }
            else if (type === 'eXIf') ctx.tiffs.push(data);
            else if (type === 'tIME') ctx.time = u16be(data, 0) + '-' + two(data[2]) + '-' + two(data[3]) + ' ' + two(data[4]) + ':' + two(data[5]) + ':' + two(data[6]);
            else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
                var z0 = data.indexOf(0), key = str(data, 0, z0 > 0 ? z0 : 0), val = '';
                if (type === 'tEXt') val = textOf(data.subarray(z0 + 1, Math.min(data.length, z0 + 2001)));
                else if (type === 'zTXt') val = '(compressed text)';
                else if (data[z0 + 1] === 0) {
                    var q = z0 + 3, nulls = 0;
                    while (q < data.length && nulls < 2) { if (data[q] === 0) nulls++; q++; }
                    val = textOf(data.subarray(q));
                } else val = '(compressed text)';
                if (key === 'XML:com.adobe.xmp' && type === 'iTXt') ctx.xmps.push(val);
                else ctx.texts.push({ key: key, value: val.slice(0, 300) || '(empty)' });
            }
            if (PNG_META[type]) ctx.blocks.push({ name: type + ' chunk', size: 12 + len });
            p += 12 + len;
            if (type === 'IEND') break;
        }
        if (p < b.length) { ctx.trail = b.length - p; ctx.blocks.push({ name: 'Data after end of image', size: ctx.trail }); }
        return ctx;
    }

    function cleanPng(b, opts) {
        var ctx = pngContext(b), mode = opts.mode || 'all', keep = opts.keep || {};
        var parts = [b.subarray(0, 8)];
        ctx.chunks.forEach(function (c) {
            var raw = b.subarray(c.start, c.end);
            if (!PNG_META[c.type]) { parts.push(raw); return; }
            if (c.type === 'eXIf') {
                if (mode === 'gps') parts.push(pngChunk('eXIf', removeGpsInPlace(c.data)));
                else if (mode === 'keep') {
                    var model = parseTiffModel(c.data), t = model ? buildExifTiff(model, opts, false) : null;
                    if (t) parts.push(pngChunk('eXIf', t));
                }
                return;
            }
            if (c.type === 'tIME') { if (mode === 'gps' || (mode === 'keep' && keep.datetime)) parts.push(raw); return; }
            var z0 = c.data.indexOf(0), key = str(c.data, 0, z0 > 0 ? z0 : 0);
            var isXmp = key === 'XML:com.adobe.xmp';
            if (mode === 'all') return;
            if (mode === 'keep' && !(isXmp ? keep.software : keep.author)) return;
            if (isXmp && c.type === 'iTXt' && c.data[z0 + 1] === 0) {
                var q = z0 + 3, nulls = 0;
                while (q < c.data.length && nulls < 2) { if (c.data[q] === 0) nulls++; q++; }
                var x = textOf(c.data.subarray(q)), y = stripXmpGps(x);
                if (y !== x) { parts.push(pngChunk('iTXt', concat([c.data.subarray(0, q), bytesOf(y)]))); return; }
            }
            parts.push(raw);
        });
        return concat(parts);
    }

    /* ---------- WebP ---------- */

    function webpChunk(fourcc, data) {
        var out = new Uint8Array(8 + pad2(data.length));
        out.set(bytesOf(fourcc), 0);
        wr32(out, 4, data.length, true);
        out.set(data, 8);
        return out;
    }

    function webpContext(b) {
        var ctx = { format: 'WebP', chunks: [], tiffs: [], xmps: [], blocks: [], icc: null, vp8x: null, dims: null, kind: '' };
        var p = 12, end = Math.min(b.length, 8 + u32le(b, 4));
        while (p + 8 <= end) {
            var fourcc = str(b, p, 4), size = u32le(b, p + 4), total = 8 + pad2(size);
            if (p + 8 + size > b.length) break;
            var data = b.subarray(p + 8, p + 8 + size);
            ctx.chunks.push({ fourcc: fourcc, start: p, end: Math.min(p + total, b.length), data: data });
            if (fourcc === 'VP8X') { ctx.vp8x = data; ctx.dims = { width: 1 + data[4] + (data[5] << 8) + (data[6] << 16), height: 1 + data[7] + (data[8] << 8) + (data[9] << 16) }; }
            else if (fourcc === 'VP8 ' && !ctx.dims && data.length > 10) { ctx.dims = { width: (data[6] | (data[7] << 8)) & 0x3fff, height: (data[8] | (data[9] << 8)) & 0x3fff }; ctx.kind = 'Lossy'; }
            else if (fourcc === 'VP8L' && data.length > 5) { var v = data[1] | (data[2] << 8) | (data[3] << 16) | (data[4] << 24); if (!ctx.dims) ctx.dims = { width: (v & 0x3fff) + 1, height: ((v >> 14) & 0x3fff) + 1 }; ctx.kind = 'Lossless'; }
            else if (fourcc === 'ICCP') ctx.icc = data;
            else if (fourcc === 'EXIF') { ctx.tiffs.push(str(data, 0, 6) === 'Exif\u0000\u0000' ? data.subarray(6) : data); ctx.blocks.push({ name: 'EXIF chunk', size: total }); }
            else if (fourcc === 'XMP ') { ctx.xmps.push(textOf(data)); ctx.blocks.push({ name: 'XMP chunk', size: total }); }
            p += total;
        }
        return ctx;
    }

    function cleanWebp(b, opts) {
        var ctx = webpContext(b), mode = opts.mode || 'all', keep = opts.keep || {};
        var body = [], hasExif = false, hasXmp = false;
        ctx.chunks.forEach(function (c) {
            if (c.fourcc === 'EXIF') {
                var d = null;
                var tiff = str(c.data, 0, 6) === 'Exif\u0000\u0000' ? c.data.subarray(6) : c.data;
                if (mode === 'gps') d = removeGpsInPlace(tiff);
                else if (mode === 'keep') { var model = parseTiffModel(tiff); d = model ? buildExifTiff(model, opts, false) : null; }
                if (d) { body.push(webpChunk('EXIF', d)); hasExif = true; }
            } else if (c.fourcc === 'XMP ') {
                if (mode === 'all' || (mode === 'keep' && !keep.software)) return;
                var x = textOf(c.data), y = mode === 'gps' || mode === 'keep' ? stripXmpGps(x) : x;
                body.push(webpChunk('XMP ', y === x ? c.data : bytesOf(y))); hasXmp = true;
            } else body.push(new Uint8Array(b.subarray(c.start, c.end)));
        });
        var all = concat(body);
        if (str(all, 0, 4) === 'VP8X') { all[8] = (all[8] & ~0x0c) | (hasExif ? 0x08 : 0) | (hasXmp ? 0x04 : 0); }
        var head = new Uint8Array(12);
        head.set(bytesOf('RIFF'), 0); wr32(head, 4, all.length + 4, true); head.set(bytesOf('WEBP'), 8);
        return concat([head, all]);
    }

    /* ---------- analysis ---------- */

    function formatSize(n) {
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
        return (n / (1024 * 1024)).toFixed(1) + ' MB';
    }

    var GROUP_TITLES = { camera: 'Camera and device', datetime: 'Date and time', gps: 'GPS location', software: 'Software and editing', tech: 'Exposure and technical settings', author: 'Author, copyright and comments', xmp: 'XMP data', iptc: 'IPTC data', makernote: 'Manufacturer notes', thumbnail: 'Embedded thumbnail', pngtext: 'PNG text chunks' };
    var GROUP_ORDER = ['gps', 'camera', 'datetime', 'software', 'author', 'tech', 'xmp', 'iptc', 'makernote', 'thumbnail', 'pngtext'];

    function analyze(bytes) {
        var b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        var f = detect(b), ctx;
        if (f === 'jpeg') ctx = jpegContext(b);
        else if (f === 'png') ctx = pngContext(b);
        else if (f === 'webp') ctx = webpContext(b);
        else {
            var e = new Error(f === 'heic' ? 'HEIC and AVIF photos are not supported yet. On iPhone, set Settings, Camera, Formats, Most Compatible, or export the photo as JPG first.' : 'Unsupported file. Use a JPG, PNG or WebP image.');
            e.code = f === 'heic' ? 'HEIC' : 'UNSUPPORTED';
            throw e;
        }
        var rep = { format: ctx.format, bytes: b.length, width: 0, height: 0, info: [], groups: [], allTags: [], blocks: ctx.blocks, gps: null, orientation: 1, thumbnail: false, hasMetadata: ctx.blocks.length > 0, tags: 0 };
        var groups = {};
        function add(g, label, value, extra) {
            if (value === '' || value === undefined || value === null) return;
            (groups[g] = groups[g] || []).push(Object.assign({ label: label, value: String(value) }, extra || {}));
        }
        function row(src, tag, name, value) { rep.allTags.push({ src: src, tag: tag, name: name, value: String(value).slice(0, 400) }); }
        var SRC = { ifd0: 'EXIF IFD0', exif: 'EXIF', gps: 'GPS', ifd1: 'EXIF IFD1', interop: 'EXIF Interop' };

        // EXIF
        var model = null;
        ctx.tiffs.forEach(function (t, idx) {
            var m = parseTiffModel(t);
            if (!m) return;
            if (!model) model = m;
            ['ifd0', 'exif', 'gps', 'ifd1', 'interop'].forEach(function (ifd) {
                var entries = m[ifd];
                Object.keys(entries).map(Number).sort(function (a, c) { return a - c; }).forEach(function (tag) {
                    if (idx > 0) return;
                    var en = entries[tag];
                    if (POINTERS[tag] && ifd !== 'ifd1') return;
                    var val = formatEntry(ifd, en, m.le);
                    var name = tagName(ifd, tag);
                    rep.tags++;
                    row(SRC[ifd], '0x' + ('0000' + tag.toString(16)).slice(-4), name, val === '' ? '(empty)' : val);
                    if (ifd === 'ifd1' || ifd === 'interop') return;
                    var g = groupOf(ifd, tag);
                    if (g === 'orientation') { rep.orientation = decodeNums(en, m.le)[0] || 1; return; }
                    if (g === 'other' || g === 'gps') return;
                    if (g === 'makernote') { add('makernote', 'MakerNote', 'Present (' + formatSize(en.raw.length) + ' of manufacturer specific data)'); return; }
                    add(g, name, val, SENSITIVE[tag] ? { sensitive: true } : null);
                });
            });
        });
        if (model) {
            if (rep.orientation > 1) add('tech', 'Orientation', (ORIENT[rep.orientation] || rep.orientation) + ' (' + rep.orientation + ')');
            if (model.thumb || nKeys(model.ifd1)) { rep.thumbnail = true; add('thumbnail', 'Embedded thumbnail', model.thumb ? 'Yes, ' + formatSize(model.thumb.length) + ' (a small copy of the original photo, kept even if you cropped it)' : 'Present'); }
            // GPS
            var g = model.gps;
            if (nKeys(g)) {
                var lat = g[2] ? decodeNums(g[2], model.le) : null, lon = g[4] ? decodeNums(g[4], model.le) : null;
                var dms = function (a) { return a && a.length >= 3 ? a[0] + a[1] / 60 + a[2] / 3600 : null; };
                var la = dms(lat), lo = dms(lon);
                var altRef = g[5] ? decodeNums(g[5], model.le)[0] : 0, alt = g[6] ? decodeNums(g[6], model.le)[0] : null;
                if (la !== null && lo !== null && !(la === 0 && lo === 0)) {
                    if (g[1] && decodeAscii(g[1]) === 'S') la = -la;
                    if (g[3] && decodeAscii(g[3]) === 'W') lo = -lo;
                    rep.gps = { lat: la, lon: lo, alt: alt === null ? null : (altRef === 1 ? -alt : alt), url: osmUrl(la, lo) };
                } else rep.gps = { lat: null, lon: null, alt: null, partial: true };
                Object.keys(g).map(Number).sort(function (a, c) { return a - c; }).forEach(function (tag) {
                    add('gps', tagName('gps', tag), formatEntry('gps', g[tag], model.le), tag === 2 || tag === 4 || tag === 1 || tag === 3 ? { sensitive: true } : null);
                });
            }
        }

        // XMP
        ctx.xmps.forEach(function (x) {
            xmpSummary(x).forEach(function (r) { add('xmp', r.label, r.value); });
            xmpRows(x).forEach(function (r) { rep.tags++; row('XMP', '', r.name, r.value); });
            var tool = xmpGet(x, 'CreatorTool');
            if (tool) add('software', 'Editing software (XMP)', tool);
            if (!rep.gps) { var xg = xmpGps(x); if (xg) { rep.gps = { lat: xg.lat, lon: xg.lon, alt: null, url: osmUrl(xg.lat, xg.lon) }; } else if (/[A-Za-z0-9]:[A-Za-z]*GPS[A-Za-z]*[=>]/.test(x)) rep.gps = { lat: null, lon: null, alt: null, partial: true }; }
        });

        // IPTC
        (ctx.iptc || []).forEach(function (d) {
            parseIptc(d).forEach(function (r) { add('iptc', r.label, r.value); rep.tags++; row('IPTC', '', r.label, r.value); });
        });

        // comments and PNG text
        (ctx.comments || []).forEach(function (c) { if (c.trim()) { add('author', 'JPEG comment', c); rep.tags++; row('JPEG COM', '', 'Comment', c); } });
        (ctx.texts || []).forEach(function (t) { add('pngtext', t.key || 'Text', t.value); rep.tags++; row('PNG text', '', t.key || 'Text', t.value); });
        if (ctx.time) { add('datetime', 'Last modified (PNG tIME)', ctx.time); rep.tags++; row('PNG tIME', '', 'tIME', ctx.time); }

        // file info
        var dims = null, extra = [];
        if (ctx.format === 'JPEG') {
            var s = ctx.j.sof;
            if (s) { dims = { width: s.width, height: s.height }; extra.push(['Encoding', ([0xc2, 0xc6, 0xca, 0xce].indexOf(s.marker) >= 0 ? 'Progressive' : 'Baseline') + ', ' + s.precision + ' bits per channel']); extra.push(['Color mode', { 1: 'Grayscale', 3: 'Color (YCbCr)', 4: 'CMYK' }[s.comps] || s.comps + ' channels']); }
            if (ctx.jfif && ctx.jfif.length >= 14) extra.push(['JFIF density', u16be(ctx.jfif, 8) + ' x ' + u16be(ctx.jfif, 10) + ' ' + ({ 0: 'pixels (no unit)', 1: 'dpi', 2: 'dots per cm' }[ctx.jfif[7]] || '')]);
            if (ctx.icc.length) { ctx.icc.sort(function (a, c) { return a.seq - c.seq; }); ctx.iccData = concat(ctx.icc.map(function (x) { return x.data; })); }
        } else if (ctx.format === 'PNG') {
            if (ctx.ihdr) { dims = { width: ctx.ihdr.width, height: ctx.ihdr.height }; extra.push(['Color mode', ({ 0: 'Grayscale', 2: 'RGB', 3: 'Palette', 4: 'Grayscale with alpha', 6: 'RGB with alpha' }[ctx.ihdr.colorType] || 'Type ' + ctx.ihdr.colorType) + ', ' + ctx.ihdr.depth + ' bits']); extra.push(['Interlacing', ctx.ihdr.interlace ? 'Adam7' : 'None']); }
            if (ctx.phys && ctx.phys.unit === 1) extra.push(['Pixel density', Math.round(ctx.phys.x * 0.0254) + ' dpi']);
        } else {
            dims = ctx.dims;
            if (ctx.kind) extra.push(['Compression', ctx.kind]);
            if (ctx.icc) ctx.iccData = ctx.icc;
        }
        if (dims) { rep.width = dims.width; rep.height = dims.height; }
        rep.info.push({ label: 'Format', value: ctx.format });
        rep.info.push({ label: 'File size', value: formatSize(b.length) });
        if (dims) rep.info.push({ label: 'Dimensions', value: dims.width + ' x ' + dims.height + ' px (' + (dims.width * dims.height / 1e6).toFixed(1) + ' megapixels)' });
        var prof = ctx.iccData ? iccInfo(ctx.iccData) : null;
        if (prof) rep.info.push({ label: 'Color profile', value: (prof.desc || 'Embedded ICC profile') + ' (' + prof.space + ', ICC ' + prof.version + ', ' + formatSize(prof.size) + ')' });
        else if (ctx.iccName) rep.info.push({ label: 'Color profile', value: ctx.iccName });
        else if (ctx.srgb) rep.info.push({ label: 'Color profile', value: 'sRGB (declared by the file)' });
        else rep.info.push({ label: 'Color profile', value: 'None embedded (viewers assume sRGB)' });
        extra.forEach(function (x) { rep.info.push({ label: x[0], value: x[1] }); });
        if (rep.orientation > 1) rep.info.push({ label: 'Orientation', value: (ORIENT[rep.orientation] || rep.orientation) + ' (value ' + rep.orientation + ')' });

        GROUP_ORDER.forEach(function (id) {
            if (groups[id] && groups[id].length) rep.groups.push({ id: id, title: GROUP_TITLES[id], fields: groups[id] });
        });
        rep.hasMetadata = rep.groups.length > 0 || ctx.blocks.length > 0;
        return rep;
    }

    function clean(bytes, options) {
        var b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        var opts = options || {};
        var f = detect(b);
        var out;
        if (f === 'jpeg') out = cleanJpeg(b, opts);
        else if (f === 'png') out = cleanPng(b, opts);
        else if (f === 'webp') out = cleanWebp(b, opts);
        else analyze(b);
        return { bytes: out, format: f };
    }

    /* ---------- tiny ZIP writer (stored, no compression) ---------- */

    function zip(files) {
        var enc = new TextEncoder();
        var parts = [], central = [], offset = 0;
        var d = new Date();
        var dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
        var dosDate = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
        files.forEach(function (f) {
            var name = enc.encode(f.name), crc = crc32(f.bytes), size = f.bytes.length;
            var lh = new DataView(new ArrayBuffer(30));
            lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true);
            lh.setUint16(8, 0, true); lh.setUint16(10, dosTime, true); lh.setUint16(12, dosDate, true);
            lh.setUint32(14, crc, true); lh.setUint32(18, size, true); lh.setUint32(22, size, true);
            lh.setUint16(26, name.length, true); lh.setUint16(28, 0, true);
            parts.push(new Uint8Array(lh.buffer), name, f.bytes);
            var ch = new DataView(new ArrayBuffer(46));
            ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true);
            ch.setUint16(10, 0, true); ch.setUint16(12, dosTime, true); ch.setUint16(14, dosDate, true);
            ch.setUint32(16, crc, true); ch.setUint32(20, size, true); ch.setUint32(24, size, true);
            ch.setUint16(28, name.length, true); ch.setUint32(42, offset, true);
            central.push(new Uint8Array(ch.buffer), name);
            offset += 30 + name.length + size;
        });
        var cd = concat(central);
        var end = new DataView(new ArrayBuffer(22));
        end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
        end.setUint32(12, cd.length, true); end.setUint32(16, offset, true);
        return concat(parts.concat([cd, new Uint8Array(end.buffer)]));
    }

    var Core = { detect: detect, analyze: analyze, clean: clean, zip: zip, crc32: crc32, parseTiffModel: parseTiffModel, MAX_FILE_BYTES: MAX_FILE_BYTES, MAX_FILES: MAX_FILES };
    if (typeof module !== 'undefined' && module.exports) module.exports = Core;
    root.OnlinePgpExif = Core;

    if (typeof document === 'undefined') return;

    /* ---------- Browser UI ---------- */

    function $(id) { return document.getElementById(id); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }

    function setStatus(type, msg) {
        var s = $('exifStatus');
        s.className = 'tool-status' + (type ? ' ' + type : '');
        s.textContent = msg || '';
    }

    function readFile(file) {
        return new Promise(function (resolve, reject) {
            var r = new FileReader();
            r.onload = function () { resolve(new Uint8Array(r.result)); };
            r.onerror = function () { reject(new Error('Could not read ' + file.name)); };
            r.readAsArrayBuffer(file);
        });
    }

    function cleanName(name, format) {
        var base = (name || 'image').replace(/\.[^.]+$/, '');
        var m = /\.jpe?g$/i.exec(name || '');
        var ext = format === 'JPEG' ? (m ? m[0].toLowerCase() : '.jpg') : format === 'PNG' ? '.png' : '.webp';
        return base + '-clean' + ext;
    }

    var MIME = { JPEG: 'image/jpeg', PNG: 'image/png', WebP: 'image/webp' };
    var items = [];

    function download(blob, name) {
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url; a.download = name;
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
    }

    function currentOptions() {
        var mode = document.querySelector('input[name="exifMode"]:checked').value;
        var keep = {};
        ['camera', 'datetime', 'tech', 'software', 'author'].forEach(function (g) { keep[g] = $('exifKeep-' + g).checked; });
        return { mode: mode, keep: keep, keepOrientation: $('exifKeepOrientation').checked };
    }

    function fieldValue(rep, label) {
        for (var i = 0; i < rep.groups.length; i++) for (var j = 0; j < rep.groups[i].fields.length; j++) if (rep.groups[i].fields[j].label === label) return rep.groups[i].fields[j].value;
        return '';
    }

    function toInputDate(v) {
        var m = /^(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})$/.exec(v || '');
        return m ? m[1] + '-' + m[2] + '-' + m[3] + 'T' + m[4] + ':' + m[5] + ':' + m[6] : '';
    }
    function fromInputDate(v) {
        var m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(v || '');
        return m ? m[1] + ':' + m[2] + ':' + m[3] + ' ' + m[4] + ':' + m[5] + ':' + (m[6] || '00') : '';
    }

    function renderTable(rows) {
        var wrap = el('div', 'table-wrap exif-tags-wrap');
        var t = el('table', 'compare-table compare-table--stack exif-tags-table');
        t.setAttribute('role', 'table');
        var thead = el('thead'); thead.setAttribute('role', 'rowgroup');
        var hr = el('tr'); hr.setAttribute('role', 'row');
        ['Tag', 'Source', 'Code', 'Value'].forEach(function (h) { var th = el('th', '', h); th.scope = 'col'; th.setAttribute('role', 'columnheader'); hr.appendChild(th); });
        thead.appendChild(hr); t.appendChild(thead);
        var tb = el('tbody'); tb.setAttribute('role', 'rowgroup');
        rows.forEach(function (r) {
            var tr = el('tr'); tr.setAttribute('role', 'row');
            var th = el('th', '', r.name); th.scope = 'row'; th.setAttribute('role', 'rowheader'); tr.appendChild(th);
            [['Source', r.src], ['Code', r.tag || '-'], ['Value', r.value]].forEach(function (c) { var td = el('td', c[0] === 'Value' ? 'exif-val' : '', c[1]); td.setAttribute('data-label', c[0]); td.setAttribute('role', 'cell'); tr.appendChild(td); });
            tb.appendChild(tr);
        });
        t.appendChild(tb); wrap.appendChild(t);
        return wrap;
    }

    function fieldList(fields) {
        var dl = el('dl', 'exif-fields');
        fields.forEach(function (f) {
            var row = el('div', 'exif-field' + (f.sensitive ? ' is-sensitive' : ''));
            row.appendChild(el('dt', '', f.label));
            row.appendChild(el('dd', '', f.value));
            dl.appendChild(row);
        });
        return dl;
    }

    function summaryOfRemaining(rep) {
        var names = rep.groups.map(function (g) { return g.title; });
        return names.length ? 'Still in the file: ' + names.join(', ') + '.' : 'No metadata left. Only technical image info remains (size, color profile).';
    }

    function renderCard(item) {
        var rep = item.report, card = el('article', 'exif-card');
        item.card = card;
        var head = el('div', 'exif-card-head');
        var thumb = el('img', 'exif-thumb'); thumb.alt = '';
        thumb.src = URL.createObjectURL(item.file); thumb.onload = function () { URL.revokeObjectURL(thumb.src); };
        head.appendChild(thumb);
        var info = el('div', 'exif-card-info');
        info.appendChild(el('h3', 'exif-card-title', item.file.name));
        info.appendChild(el('p', 'exif-card-meta', rep.format + ', ' + formatSize(rep.bytes) + (rep.width ? ', ' + rep.width + ' x ' + rep.height + ' px' : '') + (rep.hasMetadata ? ', ' + rep.blocks.length + ' metadata block' + (rep.blocks.length === 1 ? '' : 's') : ', no metadata')));
        head.appendChild(info);
        card.appendChild(head);

        if (rep.gps) {
            var g = el('div', 'exif-gps-alert'); g.setAttribute('role', 'alert');
            g.appendChild(el('strong', '', 'GPS location found in this photo. '));
            if (rep.gps.lat !== null) {
                g.appendChild(document.createTextNode('Anyone who gets the original file can see where it was taken: ' + rep.gps.lat.toFixed(6) + ', ' + rep.gps.lon.toFixed(6) + (rep.gps.alt !== null ? ' (altitude ' + Math.round(rep.gps.alt) + ' m)' : '') + '. '));
                var a = el('a', '', 'Open this place on OpenStreetMap'); a.href = rep.gps.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
                g.appendChild(a);
                g.appendChild(document.createTextNode(' (opens a third party site).'));
            } else g.appendChild(document.createTextNode('Location fields are present in the file.'));
            card.appendChild(g);
        }

        if (!rep.hasMetadata) {
            card.appendChild(el('p', 'exif-none', 'No hidden metadata found in this file. Images downloaded from social apps or messaging apps, and screenshots, often have none.'));
        }

        var infoBox = el('details', 'exif-section'); infoBox.open = true;
        infoBox.appendChild(el('summary', '', 'File information'));
        infoBox.appendChild(fieldList(rep.info));
        card.appendChild(infoBox);

        rep.groups.forEach(function (grp) {
            var d = el('details', 'exif-section' + (grp.id === 'gps' ? ' is-gps' : '')); d.open = true;
            d.appendChild(el('summary', '', grp.title + ' (' + grp.fields.length + ')'));
            d.appendChild(fieldList(grp.fields));
            card.appendChild(d);
        });

        if (rep.allTags.length) {
            var all = el('details', 'exif-section exif-alltags');
            all.appendChild(el('summary', '', 'All tags (' + rep.allTags.length + ')'));
            all.appendChild(renderTable(rep.allTags));
            card.appendChild(all);
        }

        if (rep.format === 'JPEG') {
            var ed = el('details', 'exif-section exif-edit');
            ed.appendChild(el('summary', '', 'Edit a few fields (optional, JPG only)'));
            ed.appendChild(el('p', 'exif-edit-hint', 'Fix a wrong date or add your copyright. Fields you change are written losslessly into a fresh, minimal EXIF block, whatever removal option you picked. Editing also drops the manufacturer notes and the thumbnail. Empty a field to remove it. Untouched fields follow the removal option.'));
            var grid = el('div', 'exif-edit-grid');
            item.inputs = {};
            [['dateTimeOriginal', 'Date taken', 'datetime-local', toInputDate(fieldValue(rep, 'DateTimeOriginal'))], ['artist', 'Author (Artist)', 'text', fieldValue(rep, 'Artist')], ['copyright', 'Copyright', 'text', fieldValue(rep, 'Copyright')], ['description', 'Description', 'text', fieldValue(rep, 'ImageDescription')]].forEach(function (f) {
                var lab = el('label', 'exif-edit-field'); lab.appendChild(el('span', '', f[1]));
                var inp = el('input'); inp.type = f[2]; inp.value = f[3]; if (f[2] === 'datetime-local') inp.step = 1; inp.autocomplete = 'off';
                inp.setAttribute('aria-label', f[1]);
                lab.appendChild(inp); grid.appendChild(lab);
                item.inputs[f[0]] = { input: inp, initial: f[3] };
            });
            ed.appendChild(grid);
            card.appendChild(ed);
        }

        var actions = el('div', 'exif-card-actions');
        var btn = el('button', 'exif-clean-one', 'CLEAN THIS PHOTO'); btn.type = 'button';
        btn.addEventListener('click', function () { cleanItem(item); refreshZip(); });
        actions.appendChild(btn);
        card.appendChild(actions);
        item.resultBox = el('div', 'exif-result'); item.resultBox.hidden = true;
        card.appendChild(item.resultBox);
        return card;
    }

    function collectEdits(item) {
        if (!item.inputs) return undefined;
        var edits = {}, any = false;
        Object.keys(item.inputs).forEach(function (k) {
            var o = item.inputs[k], v = o.input.value;
            if (v === o.initial) return;
            edits[k] = k === 'dateTimeOriginal' ? (v ? fromInputDate(v) : '') : v.trim();
            any = true;
        });
        return any ? edits : undefined;
    }

    function cleanItem(item) {
        var box = item.resultBox; box.hidden = false; box.innerHTML = '';
        try {
            var opts = currentOptions();
            opts.edits = collectEdits(item);
            var res = clean(item.bytes, opts);
            var after = analyze(res.bytes);
            item.result = { name: cleanName(item.file.name, item.report.format), bytes: res.bytes };
            box.className = 'exif-result is-done';
            box.appendChild(el('p', 'exif-result-title', 'Cleaned: ' + formatSize(item.bytes.length) + ' to ' + formatSize(res.bytes.length) + '. ' + summaryOfRemaining(after)));
            if (opts.mode === 'gps') box.appendChild(el('p', 'exif-card-meta', 'Only the GPS location was removed. Other metadata, such as camera and date, is still in the file.'));
            var dl = el('button', 'downloadButton exif-dl', 'DOWNLOAD CLEAN COPY'); dl.type = 'button';
            dl.addEventListener('click', function () { download(new Blob([res.bytes], { type: MIME[item.report.format] }), item.result.name); });
            box.appendChild(dl);
        } catch (e) {
            item.result = null;
            box.className = 'exif-result is-error';
            box.appendChild(el('p', 'exif-result-title', e.message || 'Cleaning failed.'));
        }
    }

    function refreshZip() {
        var n = items.filter(function (i) { return i.result; }).length;
        $('exifZipBtn').hidden = n < 2;
    }

    function resetResults() {
        items.forEach(function (i) { i.result = null; if (i.resultBox) { i.resultBox.hidden = true; i.resultBox.innerHTML = ''; } });
        refreshZip();
    }

    function handleFiles(list) {
        var files = Array.prototype.slice.call(list || []);
        if (!files.length) return;
        if (files.length > MAX_FILES) { files = files.slice(0, MAX_FILES); }
        items = [];
        $('exifResults').innerHTML = '';
        $('exifControls').hidden = true;
        $('exifZipBtn').hidden = true;
        if (files.length > 1) {
            setTimeout(function () { var t = document.querySelector('.exif-drop .file-dropzone-title'); if (t) t.textContent = files.length + ' photos selected'; }, 0);
        }
        var chain = Promise.resolve(), gps = 0, errors = 0;
        files.forEach(function (file) {
            chain = chain.then(function () {
                if (file.size > MAX_FILE_BYTES) { errors++; showError(file, 'Too large (' + formatSize(file.size) + '). The maximum is 50 MB per photo.'); return; }
                return readFile(file).then(function (bytes) {
                    var item = { file: file, bytes: bytes, report: analyze(bytes), result: null };
                    if (item.report.gps) gps++;
                    items.push(item);
                    $('exifResults').appendChild(renderCard(item));
                }).catch(function (e) { errors++; showError(file, e.message); });
            });
        });
        chain.then(function () {
            if (items.length) $('exifControls').hidden = false;
            $('exifCleanAll').hidden = items.length < 2;
            var msg = items.length + ' photo' + (items.length === 1 ? '' : 's') + ' analyzed. Review the metadata below, then choose what to remove and click Clean.';
            if (gps) msg += ' ' + gps + ' contain' + (gps === 1 ? 's' : '') + ' a GPS location.';
            if (errors) msg += ' ' + errors + ' could not be read.';
            setStatus(items.length ? (gps ? 'warn' : 'success') : 'error', msg);
        });
    }

    function showError(file, msg) {
        var card = el('article', 'exif-card');
        card.appendChild(el('h3', 'exif-card-title', file.name));
        card.appendChild(el('p', 'exif-card-meta exif-bad', msg));
        $('exifResults').appendChild(card);
    }

    function init() {
        var input = $('exifInput');
        if (!input) return;
        input.addEventListener('change', function () { handleFiles(input.files); });
        document.addEventListener('drop', function (e) {
            var zone = e.target && e.target.closest ? e.target.closest('.exif-drop') : null;
            if (!zone || !e.dataTransfer || !e.dataTransfer.files || !e.dataTransfer.files.length) return;
            e.preventDefault(); e.stopPropagation();
            var dz = zone.querySelector('.file-dropzone'); if (dz) dz.classList.remove('is-dragover');
            handleFiles(e.dataTransfer.files);
        }, true);
        document.querySelectorAll('input[name="exifMode"]').forEach(function (r) {
            r.addEventListener('change', function () { $('exifKeepGroups').hidden = currentOptions().mode !== 'keep'; resetResults(); });
        });
        $('exifControls').addEventListener('change', function (e) { if (e.target.name !== 'exifMode') resetResults(); });
        $('exifCleanAll').addEventListener('click', function () { items.forEach(cleanItem); refreshZip(); });
        $('exifZipBtn').addEventListener('click', function () {
            var used = {};
            var files = items.filter(function (i) { return i.result; }).map(function (i) {
                var n = i.result.name, k = 2;
                while (used[n]) { n = i.result.name.replace(/(\.[^.]+)$/, '-' + k + '$1'); k++; }
                used[n] = true;
                return { name: n, bytes: i.result.bytes };
            });
            if (files.length) download(new Blob([zip(files)], { type: 'application/zip' }), 'clean-photos.zip');
        });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})(typeof window !== 'undefined' ? window : globalThis);
