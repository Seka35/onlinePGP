/*
 * OnlinePGP Video Metadata Viewer and Remover
 * Reads and cleans MP4, MOV, M4V, 3GP and M4A files (ISO base media / QuickTime) locally in the browser.
 * Nothing is uploaded and the video is never re-encoded.
 *
 * How it works, in short:
 *   - The file is only ever read with Blob.slice(). Only the small "moov" box (the index) and the
 *     metadata boxes are loaded in memory. The "mdat" box (the actual picture and sound, often 1 GB or more) is
 *     never read.
 *   - Cleaning is done IN PLACE: a metadata box is overwritten by a "free" box of exactly the same size, dates are
 *     set to zero. No byte moves, so the chunk offsets (stco / co64) stay valid and the video still plays.
 *   - The result is a new Blob made of slices of the original file plus the few patched byte ranges.
 *
 * analyze(blob, opts)  resolves to a report (groups of fields, all tags, GPS, tracks).
 * clean(blob, opts)    resolves to { blob, removed, warnings }. opts.mode is "all" or "gps".
 * Both accept opts.onProgress(fraction, label) and call opts.yield() (default: setTimeout 0) so the page stays responsive.
 */
(function (root) {
    'use strict';

    var MAX_MOOV_BYTES = 256 * 1024 * 1024;
    var MAX_FILES = 20;
    var CHUNK = 8 * 1024 * 1024;
    var MAC_EPOCH_OFFSET = 2082844800; /* seconds between 1904-01-01 and 1970-01-01 */
    var CR = '\u00a9';

    /* ===== byte helpers ===== */

    function str(b, o, n) { var s = ''; for (var i = 0; i < n && o + i < b.length; i++) s += String.fromCharCode(b[o + i]); return s; }
    function u16(b, o) { return (b[o] << 8) | b[o + 1]; }
    function u32(b, o) { return ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3]; }
    function s32(b, o) { return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]; }
    function u64(b, o) { return u32(b, o) * 4294967296 + u32(b, o + 4); }
    function setType(b, o, t) { for (var i = 0; i < 4; i++) b[o + i] = t.charCodeAt(i); }
    function utf8(b) { try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch (e) { return str(b, 0, b.length); } }
    function fail(code, msg) { var e = new Error(msg); e.code = code; return e; }
    function two(n) { return (n < 10 ? '0' : '') + n; }
    function formatSize(n) {
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
        if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
        return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
    }
    function tick() { return new Promise(function (r) { setTimeout(r, 0); }); }

    /* ===== reading a Blob without loading it ===== */

    function readRange(blob, start, end, onBytes) {
        if (end - start <= CHUNK) {
            return blob.slice(start, end).arrayBuffer().then(function (ab) { if (onBytes) onBytes(end - start); return new Uint8Array(ab); });
        }
        var out = new Uint8Array(end - start), pos = start;
        function next() {
            if (pos >= end) return Promise.resolve(out);
            var to = Math.min(end, pos + CHUNK), at = pos - start;
            return blob.slice(pos, to).arrayBuffer().then(function (ab) {
                out.set(new Uint8Array(ab), at); pos = to;
                if (onBytes) onBytes(to - start);
                return tick();
            }).then(next);
        }
        return next();
    }

    /* ===== box parsing ===== */

    /** Lists the boxes found in b[start, end). Stops at the first impossible box. */
    function parseBoxes(b, start, end) {
        var list = [], p = start;
        while (p + 8 <= end) {
            var size = u32(b, p), hdr = 8;
            if (size === 1) { if (p + 16 > end) break; size = u64(b, p + 8); hdr = 16; }
            else if (size === 0) size = end - p;
            if (size < hdr || p + size > end) break;
            list.push({ type: str(b, p + 4, 4), start: p, hdr: hdr, size: size, end: p + size });
            p += size;
        }
        return list;
    }

    /** Children of a container box. "meta" is a full box in ISO files but not in old QuickTime files. */
    function childrenOf(b, node) {
        var off = node.start + node.hdr;
        if (node.type === 'meta') off += (str(b, off + 4, 4) === 'hdlr') ? 0 : 4;
        return parseBoxes(b, off, node.end);
    }
    function find(list, type) { for (var i = 0; i < list.length; i++) if (list[i].type === type) return list[i]; return null; }
    function payload(b, n) { return b.subarray(n.start + n.hdr, n.end); }

    /** Reads the top level boxes of the whole file with small slices (never touches mdat). */
    function scanTopLevel(blob) {
        var size = blob.size, boxes = [], pos = 0, truncated = false;
        function step() {
            if (pos + 8 > size) return Promise.resolve();
            if (boxes.length > 200000) throw fail('too-many-boxes', 'This file has an unusual structure (too many top level boxes).');
            return readRange(blob, pos, Math.min(size, pos + 16)).then(function (h) {
                var bs = u32(h, 0), hdr = 8, type = str(h, 4, 4);
                if (bs === 1) { if (h.length < 16) return; bs = u64(h, 8); hdr = 16; }
                else if (bs === 0) bs = size - pos;
                if (bs < hdr || !/^[\x20-\x7e\xa9]{4}$/.test(type)) return;
                if (pos + bs > size) { truncated = KNOWN_TOP.test(type); return; }
                boxes.push({ type: type, start: pos, hdr: hdr, size: bs, end: pos + bs });
                pos += bs;
                if (boxes.length % 200 === 0) return tick().then(step);
                return step();
            });
        }
        return step().then(function () { return { boxes: boxes, trailerStart: pos < size ? pos : -1, truncated: truncated }; });
    }

    /* ===== dictionaries ===== */

    var BRANDS = { 'qt  ': 'QuickTime (.mov)', mp41: 'MP4 version 1', mp42: 'MP4 version 2', isom: 'ISO base media (MP4)', iso2: 'ISO base media (MP4)', iso4: 'ISO base media', iso5: 'ISO base media', iso6: 'ISO base media', avc1: 'MP4 with H.264', M4V: 'iTunes video (.m4v)', 'M4V ': 'iTunes video (.m4v)', 'M4A ': 'iTunes audio (.m4a)', '3gp4': '3GPP (.3gp)', '3gp5': '3GPP (.3gp)', '3gp6': '3GPP (.3gp)', '3g2a': '3GPP2 (.3g2)', 'XAVC': 'Sony XAVC', 'f4v ': 'Adobe F4V', dash: 'MPEG DASH' };
    var KNOWN_TOP = /^(ftyp|moov|mdat|moof|free|skip|wide|uuid|meta|udta|sidx|styp|mfra|pnot|junk)$/;
    var IMAGE_BRANDS = /^(heic|heix|hevc|hevx|mif1|msf1|avif|avis|crx )/;
    var UDTA_NAMES = {};
    UDTA_NAMES[CR + 'xyz'] = ['GPS location', 'location'];
    UDTA_NAMES[CR + 'mak'] = ['Device maker', 'device'];
    UDTA_NAMES[CR + 'mod'] = ['Device model', 'device'];
    UDTA_NAMES[CR + 'swr'] = ['Software version', 'software'];
    UDTA_NAMES[CR + 'too'] = ['Encoder or software', 'software'];
    UDTA_NAMES[CR + 'day'] = ['Creation date', 'dates'];
    UDTA_NAMES[CR + 'nam'] = ['Title', 'text'];
    UDTA_NAMES[CR + 'ART'] = ['Artist', 'text'];
    UDTA_NAMES[CR + 'aut'] = ['Author', 'text'];
    UDTA_NAMES[CR + 'cmt'] = ['Comment', 'text'];
    UDTA_NAMES[CR + 'des'] = ['Description', 'text'];
    UDTA_NAMES[CR + 'alb'] = ['Album', 'text'];
    UDTA_NAMES[CR + 'cpy'] = ['Copyright', 'text'];
    UDTA_NAMES[CR + 'inf'] = ['Information', 'text'];
    UDTA_NAMES[CR + 'src'] = ['Source', 'text'];
    UDTA_NAMES[CR + 'prd'] = ['Producer', 'text'];
    UDTA_NAMES[CR + 'ope'] = ['Original artist', 'text'];
    UDTA_NAMES[CR + 'wrt'] = ['Writer', 'text'];
    UDTA_NAMES[CR + 'grp'] = ['Grouping', 'text'];
    UDTA_NAMES[CR + 'gen'] = ['Genre', 'text'];
    UDTA_NAMES[CR + 'req'] = ['Requirements', 'text'];
    UDTA_NAMES[CR + 'fmt'] = ['Original format', 'text'];
    UDTA_NAMES[CR + 'hst'] = ['Host computer', 'device'];
    UDTA_NAMES[CR + 'mdl'] = ['Device model', 'device'];
    UDTA_NAMES[CR + 'url'] = ['URL', 'text'];
    UDTA_NAMES[CR + 'dir'] = ['Director', 'text'];
    UDTA_NAMES[CR + 'ed1'] = ['Edit date', 'dates'];
    UDTA_NAMES.loci = ['3GPP location', 'location'];
    UDTA_NAMES.GPMF = ['GoPro telemetry block (GPS, motion)', 'location'];
    UDTA_NAMES.titl = ['Title (3GPP)', 'text'];
    UDTA_NAMES.auth = ['Author (3GPP)', 'text'];
    UDTA_NAMES.dscp = ['Description (3GPP)', 'text'];
    UDTA_NAMES.perf = ['Performer (3GPP)', 'text'];
    UDTA_NAMES.cprt = ['Copyright', 'text'];
    UDTA_NAMES.Xtra = ['Windows Media extras', 'other'];
    UDTA_NAMES.smrd = ['Samsung data', 'device'];
    UDTA_NAMES.SDLN = ['Samsung data', 'device'];
    UDTA_NAMES.FIRM = ['GoPro firmware version', 'software'];
    UDTA_NAMES.LENS = ['GoPro lens', 'device'];
    UDTA_NAMES.CAME = ['GoPro camera id', 'device'];
    UDTA_NAMES.SETT = ['GoPro settings', 'device'];
    UDTA_NAMES.MUID = ['GoPro media unique id', 'device'];
    UDTA_NAMES.HMMT = ['GoPro HiLight tags', 'other'];
    UDTA_NAMES.BCID = ['GoPro id', 'device'];
    UDTA_NAMES.GUMI = ['GoPro unique id', 'device'];
    var ILST_NAMES = { '\u00a9nam': 'Title', '\u00a9ART': 'Artist', '\u00a9alb': 'Album', '\u00a9day': 'Date', '\u00a9too': 'Encoder or software', '\u00a9cmt': 'Comment', '\u00a9gen': 'Genre', '\u00a9wrt': 'Writer', '\u00a9grp': 'Grouping', covr: 'Cover image', cprt: 'Copyright', desc: 'Description', aART: 'Album artist' };
    var UUID_XMP = 'be7acfcb97a942e89c71999491e3afac';
    var UUID_C2PA = 'd8fec3d61b0e483c92975828877ec481';
    var UUID_KEEP = { a2394f525a9b4f14a2446c427c648df4: 1, d08a4f1810f34a82b6c832d8aba183d3: 1, '8974dbce7be74c5184f97148f9882554': 1 }; /* PIFF encryption boxes, needed to play protected files */
    var GROUPS = [
        ['location', 'GPS location'],
        ['device', 'Device and camera'],
        ['dates', 'Dates and time'],
        ['software', 'Software and encoder'],
        ['text', 'Title, author, comments'],
        ['embedded', 'Embedded data (XMP, content credentials, images)'],
        ['telemetry', 'Telemetry and sensor tracks'],
        ['other', 'Other metadata']
    ];
    var TRACK_KINDS = { vide: 'Video', soun: 'Audio', sbtl: 'Subtitles', subt: 'Subtitles', text: 'Text', tmcd: 'Timecode', meta: 'Timed metadata', hint: 'Hint', clcp: 'Closed captions', gpmd: 'GoPro telemetry' };
    var CODEC_NAMES = { avc1: 'H.264', avc3: 'H.264', hvc1: 'HEVC (H.265)', hev1: 'HEVC (H.265)', av01: 'AV1', vp09: 'VP9', mp4v: 'MPEG-4 video', apcn: 'ProRes 422', apch: 'ProRes 422 HQ', apco: 'ProRes Proxy', apcs: 'ProRes LT', ap4h: 'ProRes 4444', jpeg: 'Motion JPEG', mp4a: 'AAC', 'ac-3': 'AC-3', 'ec-3': 'E-AC-3', alac: 'Apple Lossless', 'Opus': 'Opus', 'sowt': 'PCM', 'twos': 'PCM', lpcm: 'PCM', samr: 'AMR', sawb: 'AMR-WB', '.mp3': 'MP3', gpmd: 'GoPro GPMF', camm: 'Camera motion metadata', mebx: 'Apple timed metadata', mett: 'Text metadata', metx: 'XML metadata', tx3g: '3GPP text', c608: 'CEA-608', c708: 'CEA-708' };

    /* ===== values ===== */

    function macDate(secs) {
        if (!secs) return null;
        var d = new Date((secs - MAC_EPOCH_OFFSET) * 1000);
        if (isNaN(d.getTime())) return null;
        return d.getUTCFullYear() + '-' + two(d.getUTCMonth() + 1) + '-' + two(d.getUTCDate()) + ' ' + two(d.getUTCHours()) + ':' + two(d.getUTCMinutes()) + ':' + two(d.getUTCSeconds()) + ' UTC';
    }
    function langOf(code) {
        if (!code) return '';
        var s = String.fromCharCode(((code >> 10) & 31) + 0x60, ((code >> 5) & 31) + 0x60, (code & 31) + 0x60);
        return /^[a-z]{3}$/.test(s) && s !== 'und' ? s : '';
    }
    function mapUrl(lat, lon) {
        return 'https://www.openstreetmap.org/?mlat=' + lat.toFixed(6) + '&mlon=' + lon.toFixed(6) + '#map=16/' + lat.toFixed(5) + '/' + lon.toFixed(5);
    }
    /** ISO 6709 string such as "+37.7749-122.4194+012.500/" */
    function parseIso6709(s) {
        var m = /^\s*([+-]\d{1,3}(?:\.\d+)?)([+-]\d{1,3}(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?/.exec(s || '');
        if (!m) return null;
        var lat = parseFloat(m[1]), lon = parseFloat(m[2]);
        if (!(Math.abs(lat) <= 90 && Math.abs(lon) <= 180)) return null;
        return { lat: lat, lon: lon, alt: m[3] ? parseFloat(m[3]) : null, url: mapUrl(lat, lon) };
    }
    function fixed1616(b, o) { return s32(b, o) / 65536; }
    function trimNul(s) { return s.replace(/\0+$/, '').replace(/^\0+/, ''); }

    /* ===== reading the moov tree ===== */

    /**
     * Walks moov once and gathers everything we report or clean:
     * dates, tracks, udta/meta/uuid boxes. Nodes keep their offsets inside the moov buffer.
     */
    function collectMoov(mv, moovNode) {
        var m = { dates: [], tracks: [], udtas: [], metas: [], uuids: [], mvhd: null };
        var top = childrenOf(mv, moovNode);
        top.forEach(function (n) {
            if (n.type === 'mvhd') {
                var v = mv[n.start + n.hdr];
                var o = n.start + n.hdr + 4;
                var c = v === 1 ? u64(mv, o) : u32(mv, o);
                var md = v === 1 ? u64(mv, o + 8) : u32(mv, o + 4);
                var ts = u32(mv, o + (v === 1 ? 16 : 8));
                var dur = v === 1 ? u64(mv, o + 20) : u32(mv, o + 12);
                m.mvhd = { node: n, version: v, timescale: ts, duration: ts ? dur / ts : 0 };
                m.dates.push({ box: 'mvhd', node: n, version: v, created: c, modified: md, scope: 'Movie' });
            } else if (n.type === 'trak') {
                m.tracks.push(readTrack(mv, n, m));
            } else if (n.type === 'udta') {
                m.udtas.push({ node: n, track: null });
                addNestedMeta(mv, n, null, m);
            } else if (n.type === 'meta') {
                m.metas.push(readMeta(mv, n, null));
            } else if (n.type === 'uuid') {
                m.uuids.push({ node: n, id: hex(mv, n.start + n.hdr, 16), where: 'movie' });
            }
        });
        return m;
    }
    /** Some muxers (ffmpeg, for one) put the meta box inside udta instead of next to it. */
    function addNestedMeta(mv, udta, track, m) {
        parseBoxes(mv, udta.start + udta.hdr, udta.end).forEach(function (k) {
            if (k.type !== 'meta') return;
            var r = readMeta(mv, k, track);
            r.insideUdta = true;
            m.metas.push(r);
        });
    }
    function hex(b, o, n) { var s = ''; for (var i = 0; i < n; i++) s += (b[o + i] < 16 ? '0' : '') + b[o + i].toString(16); return s; }

    function readTrack(mv, trakNode, m) {
        var t = { node: trakNode, id: 0, type: '', codec: '', width: 0, height: 0, lang: '', handlerName: '', handlerNode: null, tables: {}, keys: [], entryNode: null, index: m.tracks.length + 1 };
        childrenOf(mv, trakNode).forEach(function (n) {
            if (n.type === 'tkhd') {
                var v = mv[n.start + n.hdr], o = n.start + n.hdr + 4;
                var c = v === 1 ? u64(mv, o) : u32(mv, o);
                var md = v === 1 ? u64(mv, o + 8) : u32(mv, o + 4);
                t.id = u32(mv, o + (v === 1 ? 16 : 8));
                var w = n.end - 8;
                t.width = Math.round(fixed1616(mv, w)); t.height = Math.round(fixed1616(mv, w + 4));
                m.dates.push({ box: 'tkhd', node: n, version: v, created: c, modified: md, scope: 'Track ' + t.index });
            } else if (n.type === 'mdia') {
                childrenOf(mv, n).forEach(function (k) {
                    if (k.type === 'mdhd') {
                        var v = mv[k.start + k.hdr], o = k.start + k.hdr + 4;
                        var c = v === 1 ? u64(mv, o) : u32(mv, o);
                        var md = v === 1 ? u64(mv, o + 8) : u32(mv, o + 4);
                        t.lang = langOf(u16(mv, k.start + k.hdr + (v === 1 ? 32 : 20)));
                        m.dates.push({ box: 'mdhd', node: k, version: v, created: c, modified: md, scope: 'Track ' + t.index + ' media' });
                    } else if (k.type === 'hdlr') {
                        t.type = str(mv, k.start + k.hdr + 8, 4);
                        t.handlerNode = k;
                        var nm = mv.subarray(k.start + k.hdr + 24, k.end);
                        if (nm.length && nm[0] === nm.length - 1) nm = nm.subarray(1); /* QuickTime pascal string */
                        t.handlerName = trimNul(utf8(nm)).replace(/[\u0000-\u001f]/g, '');
                    } else if (k.type === 'minf') {
                        childrenOf(mv, k).forEach(function (s) {
                            if (s.type !== 'stbl') return;
                            childrenOf(mv, s).forEach(function (x) {
                                t.tables[x.type] = x;
                                if (x.type === 'stsd' && x.end - x.start >= 24) {
                                    var eo = x.start + x.hdr + 8;
                                    t.codec = str(mv, eo + 4, 4);
                                    t.entryNode = { start: eo, end: Math.min(x.end, eo + u32(mv, eo)), hdr: 8 };
                                }
                            });
                        });
                    }
                });
            } else if (n.type === 'udta') {
                m.udtas.push({ node: n, track: t });
                addNestedMeta(mv, n, t, m);
            } else if (n.type === 'meta') {
                m.metas.push(readMeta(mv, n, t));
            } else if (n.type === 'uuid') {
                m.uuids.push({ node: n, id: hex(mv, n.start + n.hdr, 16), where: 'track ' + t.index });
            } else if (n.type === 'tref') {
                t.tref = n;
            }
        });
        /* Apple timed metadata tracks list their keys in the sample entry, look for "location" */
        if (t.entryNode) {
            var raw = str(mv, t.entryNode.start, t.entryNode.end - t.entryNode.start);
            t.entryHasLocation = /location|gps|geo/i.test(raw);
        }
        t.telemetry = isTelemetry(t);
        return t;
    }

    function isTelemetry(t) {
        return t.type === 'meta' || t.codec === 'gpmd' || t.codec === 'camm' || t.codec === 'mett' || t.codec === 'metx' || t.codec === 'mebx';
    }
    function telemetryHasLocation(t) {
        if (t.codec === 'mebx') return !!t.entryHasLocation;
        if (t.codec === 'mett' || t.codec === 'metx') return !!t.entryHasLocation;
        return true; /* gpmd, camm, djmd and other vendor streams carry GPS */
    }

    /** meta box: keys + ilst (QuickTime/Apple) or a plain ilst (iTunes style). */
    function readMeta(mv, node, track) {
        var r = { node: node, track: track, keys: [], items: [], ilst: null, keysBox: null };
        var kids = childrenOf(mv, node);
        r.ilst = find(kids, 'ilst');
        r.keysBox = find(kids, 'keys');
        if (r.keysBox) {
            var p = r.keysBox.start + r.keysBox.hdr + 4, count = u32(mv, p); p += 4;
            for (var i = 0; i < count && p + 8 <= r.keysBox.end; i++) {
                var ks = u32(mv, p);
                if (ks < 8 || p + ks > r.keysBox.end) break;
                r.keys.push(str(mv, p + 8, ks - 8));
                p += ks;
            }
        }
        if (r.ilst) {
            parseBoxes(mv, r.ilst.start + r.ilst.hdr, r.ilst.end).forEach(function (it) {
                var d = find(parseBoxes(mv, it.start + it.hdr, it.end), 'data');
                var item = { node: it, type: it.type, key: null, kind: 0, value: '', isText: false };
                var idx = u32(mv, it.start + 4);
                if (r.keys.length && idx >= 1 && idx <= r.keys.length) item.key = r.keys[idx - 1];
                if (d && d.end - d.start >= 16) {
                    item.kind = u32(mv, d.start + d.hdr) & 0xffffff;
                    var v = mv.subarray(d.start + d.hdr + 8, d.end);
                    if (item.kind === 1 || item.kind === 0) { item.value = trimNul(utf8(v)); item.isText = true; }
                    else if (item.kind === 21) { var n = 0; for (var q = 0; q < v.length && q < 6; q++) n = n * 256 + v[q]; item.value = String(n); }
                    else if (item.kind === 23 && v.length === 4) item.value = String(new DataView(v.buffer, v.byteOffset, 4).getFloat32(0));
                    else if (item.kind === 24 && v.length === 8) item.value = String(new DataView(v.buffer, v.byteOffset, 8).getFloat64(0));
                    else if (item.kind === 13 || item.kind === 14 || item.kind === 27) item.value = (item.kind === 13 ? 'JPEG' : item.kind === 14 ? 'PNG' : 'BMP') + ' image, ' + formatSize(v.length);
                    else item.value = v.length + ' bytes';
                }
                r.items.push(item);
            });
        }
        return r;
    }

    function readUdtaChildren(mv, u) {
        return parseBoxes(mv, u.node.start + u.node.hdr, u.node.end).filter(function (n) { return n.type !== 'meta'; }).map(function (n) {
            var p = payload(mv, n), value = '', parsed = null;
            if (n.type === CR + 'xyz' && p.length >= 4) {
                value = trimNul(utf8(p.subarray(4)));
                parsed = parseIso6709(value);
            } else if (n.type.charCodeAt(0) === 0xa9 && p.length >= 4 && u16(p, 0) <= p.length - 4) {
                value = trimNul(utf8(p.subarray(4, 4 + u16(p, 0))));
            } else if (n.type === 'loci' && p.length > 20) {
                var o = 6, nul = o; while (nul < p.length && p[nul] !== 0) nul++;
                var place = utf8(p.subarray(o, nul)); o = nul + 2; /* skip the terminator and the role byte */
                if (o + 12 <= p.length) {
                    var lon = fixed1616(p, o), lat = fixed1616(p, o + 4), alt = fixed1616(p, o + 8);
                    parsed = { lat: lat, lon: lon, alt: alt, url: mapUrl(lat, lon) };
                    value = lat.toFixed(5) + ', ' + lon.toFixed(5) + (place ? ' (' + place + ')' : '');
                }
            } else if (/^(titl|auth|dscp|perf|cprt)$/.test(n.type) && p.length > 6) {
                value = trimNul(utf8(p.subarray(6)));
            } else if (n.type === 'smrd' || n.type === 'Xtra') {
                value = p.length + ' bytes';
            } else {
                value = p.length + ' bytes';
            }
            return { node: n, type: n.type, value: value, parsed: parsed };
        });
    }

    /* ===== the model of a file ===== */

    /**
     * Reads the structure: top level boxes, the moov box (in memory) and small metadata boxes next to it.
     * Resolves to a model used by both analyze() and clean().
     */
    function inspect(blob, opts) {
        opts = opts || {};
        var report = opts.onProgress || function () {};
        var model = { size: blob.size, top: [], trailerStart: -1, moov: null, mv: null, brands: [], major: '', fragmented: false, topMeta: [] };
        if (!blob || typeof blob.slice !== 'function') return Promise.reject(fail('input', 'Not a file.'));
        if (blob.size < 16) return Promise.reject(fail('empty', 'This file is too small to be a video.'));
        report(0.02, 'Reading the file structure');
        return readRange(blob, 0, 16).then(function (h) {
            var sig = str(h, 0, 4);
            if (h[0] === 0x1a && h[1] === 0x45 && h[2] === 0xdf && h[3] === 0xa3) throw fail('webm', 'This is a WebM or MKV (Matroska) file. Only MP4, MOV, M4V and 3GP videos are supported for now.');
            if (sig === 'RIFF') throw fail('riff', 'This is an AVI or other RIFF file. Only MP4, MOV, M4V and 3GP videos are supported.');
            if (sig === 'FLV' + '\u0001') throw fail('flv', 'This is an FLV file. Only MP4, MOV, M4V and 3GP videos are supported.');
            if (str(h, 4, 4) !== 'ftyp' && str(h, 4, 4) !== 'moov' && str(h, 4, 4) !== 'mdat' && str(h, 4, 4) !== 'wide' && str(h, 4, 4) !== 'free' && str(h, 4, 4) !== 'skip' && str(h, 4, 4) !== 'pnot') throw fail('format', 'This does not look like an MP4 or MOV file. Supported: MP4, MOV, M4V, 3GP, M4A.');
            return scanTopLevel(blob);
        }).then(function (scan) {
            model.top = scan.boxes; model.trailerStart = scan.trailerStart; model.truncated = scan.truncated;
            var ftyp = find(scan.boxes, 'ftyp');
            if (ftyp) {
                return readRange(blob, ftyp.start, Math.min(ftyp.end, ftyp.start + 256)).then(function (f) {
                    model.major = str(f, ftyp.hdr, 4);
                    for (var o = ftyp.hdr + 8; o + 4 <= f.length; o += 4) model.brands.push(str(f, o, 4));
                    if (IMAGE_BRANDS.test(model.major)) throw fail('image', 'This is an image container (HEIC, AVIF), not a video. Use the metadata remover for photos instead.');
                });
            }
        }).then(function () {
            var moov = find(model.top, 'moov');
            if (!moov) throw fail('no-moov', 'No movie header (moov box) found. The file may be incomplete or not an MP4 or MOV video.');
            if (moov.size > MAX_MOOV_BYTES) throw fail('moov-size', 'The movie index of this file is unusually large (' + formatSize(moov.size) + ').');
            model.fragmented = !!find(model.top, 'moof');
            report(0.05, 'Reading the movie index (' + formatSize(moov.size) + ')');
            return readRange(blob, moov.start, moov.end, function (n) { report(0.05 + 0.4 * (n / moov.size), 'Reading the movie index'); });
        }).then(function (mv) {
            var moov = find(model.top, 'moov');
            model.mv = mv;
            model.moovNode = { type: 'moov', start: 0, hdr: moov.hdr, size: moov.size, end: moov.size };
            var kids = childrenOf(mv, model.moovNode);
            if (find(kids, 'cmov')) throw fail('cmov', 'This QuickTime file has a compressed movie header, which is not supported.');
            model.moov = collectMoov(mv, model.moovNode);
            if (!model.moov.mvhd) throw fail('no-mvhd', 'The movie header (mvhd) is missing or damaged.');
            report(0.5, 'Reading metadata boxes');
            /* top level metadata boxes outside moov: XMP, content credentials, meta, udta */
            var metaBoxes = model.top.filter(function (b) { return b.type === 'uuid' || b.type === 'meta' || b.type === 'udta' || b.type === 'XMP_' || b.type === 'xml '; });
            var chain = Promise.resolve();
            metaBoxes.forEach(function (b) {
                chain = chain.then(function () {
                    var want = Math.min(b.end, b.start + b.hdr + (b.size > 4 * 1024 * 1024 ? 64 : Math.min(b.size, 4 * 1024 * 1024)));
                    return readRange(blob, b.start, want).then(function (bytes) {
                        var e = { node: b, id: b.type === 'uuid' ? hex(bytes, b.hdr, 16) : '', head: bytes, truncated: want < b.end };
                        model.topMeta.push(e);
                    });
                });
            });
            return chain;
        }).then(function () { return model; });
    }

    /* ===== analyze ===== */

    function analyze(blob, opts) {
        opts = opts || {};
        var report = opts.onProgress || function () {};
        return inspect(blob, opts).then(function (model) {
            var mv = model.mv, m = model.moov;
            var rep = { format: BRANDS[model.major] || (model.major ? 'ISO media (' + model.major.trim() + ')' : 'ISO media'), bytes: model.size, duration: m.mvhd.duration, fragmented: model.fragmented, info: [], groups: [], allTags: [], gps: null, tracks: [], hasMetadata: false, trailer: model.trailerStart >= 0 && !model.truncated ? model.size - model.trailerStart : 0, truncated: !!model.truncated, telemetryLocation: false };
            var byGroup = {};
            function add(group, label, value, o) {
                o = o || {};
                (byGroup[group] = byGroup[group] || []).push({ label: label, value: value, sensitive: !!o.sensitive });
                rep.allTags.push({ name: label, src: o.src || '', tag: o.tag || '', value: value });
            }
            function setGps(g) { if (g && !rep.gps) rep.gps = g; }

            rep.info.push({ label: 'File size', value: formatSize(model.size) });
            rep.info.push({ label: 'Container', value: rep.format + (model.brands.length ? ' (compatible: ' + model.brands.filter(function (x, i, a) { return a.indexOf(x) === i; }).join(', ') + ')' : '') });
            if (m.mvhd.duration) rep.info.push({ label: 'Duration', value: fmtDuration(m.mvhd.duration) });
            if (model.fragmented) rep.info.push({ label: 'Layout', value: 'Fragmented MP4 (streaming layout)' });

            /* tracks */
            m.tracks.forEach(function (t) {
                var kind = TRACK_KINDS[t.type] || (t.type || 'Unknown');
                var codec = CODEC_NAMES[t.codec] || t.codec;
                var line = kind + (codec ? ', ' + codec : '') + (t.width && t.height && t.type === 'vide' ? ', ' + t.width + ' x ' + t.height : '') + (t.lang ? ', language ' + t.lang : '');
                rep.tracks.push({ index: t.index, type: t.type, codec: t.codec, telemetry: t.telemetry, text: line });
                rep.info.push({ label: 'Track ' + t.index, value: line });
                if (t.handlerName && !/^(\s*)$/.test(t.handlerName)) add('software', 'Track ' + t.index + ' handler name', t.handlerName, { src: 'hdlr', tag: 'hdlr' });
                if (t.telemetry) {
                    var loc = telemetryHasLocation(t);
                    if (loc) rep.telemetryLocation = true;
                    add('telemetry', 'Track ' + t.index + ': ' + (CODEC_NAMES[t.codec] || t.codec || 'timed metadata'), 'A sensor or metadata track stored in the media data' + (loc ? ' (may contain GPS positions)' : ''), { src: 'trak', tag: t.codec, sensitive: loc });
                }
            });

            /* dates */
            var seen = {};
            m.dates.forEach(function (d) {
                var c = macDate(d.created), md = macDate(d.modified);
                if (c) add('dates', d.scope + ' created', c, { src: d.box, tag: d.box });
                if (md && md !== c) add('dates', d.scope + ' modified', md, { src: d.box, tag: d.box });
                if ((c || md) && !seen[d.box]) seen[d.box] = 1;
            });

            /* udta */
            m.udtas.forEach(function (u) {
                readUdtaChildren(mv, u).forEach(function (c) {
                    var def = UDTA_NAMES[c.type] || ['Box "' + c.type + '"', 'other'];
                    var label = (u.track ? 'Track ' + u.track.index + ': ' : '') + def[0];
                    if (def[1] === 'location') {
                        if (c.parsed) { setGps(c.parsed); add('location', label, c.value || (c.parsed.lat.toFixed(5) + ', ' + c.parsed.lon.toFixed(5)), { src: 'udta', tag: c.type, sensitive: true }); }
                        else add('location', label, c.value, { src: 'udta', tag: c.type, sensitive: true });
                    } else add(def[1], label, c.value, { src: 'udta', tag: c.type, sensitive: def[1] === 'device' || def[1] === 'software' ? false : false });
                });
            });

            /* meta (keys + ilst) */
            m.metas.forEach(function (mt) {
                mt.items.forEach(function (it) {
                    var key = it.key || it.type, label, group = 'other', sensitive = false;
                    var low = String(key).toLowerCase();
                    if (it.type === CR + 'xyz' || /iso6709/.test(low)) {
                        var g = parseIso6709(it.value);
                        if (g) setGps(g);
                        group = 'location'; sensitive = true; label = 'Location (ISO 6709)';
                    } else if (/location|gps|geo/.test(low)) { group = 'location'; sensitive = true; label = prettyKey(key); }
                    else if (/make$|\.make|manufacturer/.test(low)) { group = 'device'; label = 'Device maker'; }
                    else if (/model$|\.model/.test(low)) { group = 'device'; label = 'Device model'; }
                    else if (/software|encoder|too$|version|swr/.test(low) || it.type === CR + 'too') { group = 'software'; label = prettyKey(key); }
                    else if (/creationdate|date|\bday\b/.test(low) || it.type === CR + 'day') { group = 'dates'; label = prettyKey(key); }
                    else if (/content\.identifier|identifier|uuid|serial|\bid$/.test(low)) { group = 'device'; label = prettyKey(key); sensitive = false; }
                    else if (it.type === 'covr') { group = 'embedded'; label = 'Cover image'; }
                    else if (ILST_NAMES[it.type]) { group = 'text'; label = ILST_NAMES[it.type]; }
                    else { label = prettyKey(key); }
                    add(group, (mt.track ? 'Track ' + mt.track.index + ': ' : '') + label, it.value, { src: 'meta/ilst', tag: it.key || it.type, sensitive: sensitive });
                });
                if (!mt.items.length) add('other', (mt.track ? 'Track ' + mt.track.index + ': ' : '') + 'Empty meta box', 'No readable items', { src: 'meta', tag: 'meta' });
            });

            /* uuid boxes in moov, then top level metadata boxes */
            m.uuids.forEach(function (u) {
                add('embedded', 'Vendor box (uuid ' + u.id.slice(0, 8) + ')', 'Custom data in ' + u.where + ', ' + formatSize(u.node.size), { src: 'uuid', tag: 'uuid' });
            });
            model.topMeta.forEach(function (e) {
                var b = e.node;
                if (b.type === 'uuid' && e.id === UUID_XMP) {
                    var xml = e.truncated ? '' : utf8(e.head.subarray(b.hdr + 16));
                    add('embedded', 'XMP metadata packet', formatSize(b.size) + ' of XML (Adobe XMP)', { src: 'uuid', tag: 'XMP', sensitive: false });
                    var gx = xmpGps(xml);
                    if (gx) { setGps(gx); add('location', 'GPS location (in XMP)', gx.lat.toFixed(6) + ', ' + gx.lon.toFixed(6), { src: 'XMP', tag: 'exif:GPS', sensitive: true }); }
                    else if (/GPS(Latitude|Longitude)/.test(xml)) add('location', 'GPS location (in XMP)', 'Present', { src: 'XMP', tag: 'exif:GPS', sensitive: true });
                    var sw = /xmp:CreatorTool(?:>|=")([^<"]{1,120})/.exec(xml);
                    if (sw) add('software', 'Creator tool (XMP)', sw[1], { src: 'XMP', tag: 'xmp:CreatorTool' });
                } else if (b.type === 'uuid' && e.id === UUID_C2PA) {
                    add('embedded', 'Content Credentials (C2PA)', formatSize(b.size) + ' signed provenance manifest', { src: 'uuid', tag: 'C2PA' });
                } else if (b.type === 'uuid') {
                    if (!UUID_KEEP[e.id]) add('embedded', 'Vendor box (uuid ' + e.id.slice(0, 8) + ')', formatSize(b.size) + ' of custom data', { src: 'uuid', tag: 'uuid' });
                } else if (b.type === 'XMP_' || b.type === 'xml ') {
                    add('embedded', 'XML metadata box', formatSize(b.size), { src: b.type, tag: b.type });
                } else {
                    add('other', 'Top level "' + b.type + '" box', formatSize(b.size), { src: b.type, tag: b.type });
                }
            });
            if (rep.trailer) add('other', 'Unrecognized data after the last box', formatSize(rep.trailer) + ' (some phones append vendor data here)', { src: 'file end', tag: '' });

            if (rep.gps) { rep.gps.text = rep.gps.lat.toFixed(6) + ', ' + rep.gps.lon.toFixed(6); }
            GROUPS.forEach(function (g) { if (byGroup[g[0]] && byGroup[g[0]].length) rep.groups.push({ id: g[0], title: g[1], fields: byGroup[g[0]] }); });
            rep.hasMetadata = rep.groups.length > 0;
            report(1, 'Done');
            return rep;
        });
    }

    function prettyKey(k) {
        var s = String(k).replace(/^com\.(apple\.quicktime|android|apple)\./, '').replace(/[._-]+/g, ' ').trim();
        return s ? s.charAt(0).toUpperCase() + s.slice(1) : 'Item';
    }
    function fmtDuration(sec) {
        var h = Math.floor(sec / 3600), mi = Math.floor((sec % 3600) / 60), s = sec % 60;
        return (h ? h + ' h ' : '') + (h || mi ? mi + ' min ' : '') + s.toFixed(s < 10 && !h && !mi ? 1 : 0) + ' s';
    }
    function xmpGps(xml) {
        if (!xml) return null;
        var la = /GPSLatitude(?:>|=")([^<"]+)/.exec(xml), lo = /GPSLongitude(?:>|=")([^<"]+)/.exec(xml);
        if (!la || !lo) return null;
        function deg(s) {
            var m = /^\s*(\d+),(\d+(?:\.\d+)?)([NSEW])/.exec(s);
            if (!m) return null;
            var v = parseFloat(m[1]) + parseFloat(m[2]) / 60;
            return /[SW]/.test(m[3]) ? -v : v;
        }
        var lat = deg(la[1]), lon = deg(lo[1]);
        return lat === null || lon === null ? null : { lat: lat, lon: lon, alt: null, url: mapUrl(lat, lon) };
    }

    /* ===== cleaning ===== */

    /** Turns a box into a "free" box of the same size: same header size, zeroed payload. */
    function freeBox(buf, n) {
        setType(buf, n.start + 4, 'free');
        for (var i = n.start + n.hdr; i < n.end; i++) buf[i] = 0;
    }
    function zeroDates(buf, d) {
        var o = d.node.start + d.node.hdr + 4, len = d.version === 1 ? 16 : 8;
        for (var i = 0; i < len; i++) buf[o + i] = 0;
    }
    /** Blanks GPS values of an XMP packet with spaces. The length is unchanged, so the XML stays valid. */
    function blankXmpGps(bytes) {
        var s = str(bytes, 0, bytes.length), changed = false;
        var out = s.replace(/<(exif|Iptc4xmpExt|Iptc4xmpCore|photoshop|xmp):(GPS[A-Za-z]*|LocationShown|LocationCreated|City|State|Country|Location)(\s[^>]*)?(\/>|>[\s\S]*?<\/\1:\2>)/g, function (m0) { changed = true; return new Array(m0.length + 1).join(' '); })
            .replace(/\s(exif|Iptc4xmpExt|Iptc4xmpCore):(GPS[A-Za-z]*|Location)="[^"]*"/g, function (m0) { changed = true; return new Array(m0.length + 1).join(' '); });
        if (!changed) return null;
        var res = new Uint8Array(bytes.length);
        for (var i = 0; i < out.length; i++) res[i] = out.charCodeAt(i) & 255;
        return res;
    }

    /** Byte ranges of the samples of one track, computed from stsc, stsz and stco or co64. */
    function sampleRanges(mv, t) {
        var T = t.tables;
        if (!T.stsc || !T.stsz || !(T.stco || T.co64)) return null;
        var sc = T.stsc, runs = [], cnt = u32(mv, sc.start + sc.hdr + 4), i;
        for (i = 0; i < cnt; i++) { var o = sc.start + sc.hdr + 8 + i * 12; runs.push([u32(mv, o), u32(mv, o + 4)]); }
        var sz = T.stsz, fixed = u32(mv, sz.start + sz.hdr + 4), total = u32(mv, sz.start + sz.hdr + 8), sizesAt = sz.start + sz.hdr + 12;
        var co = T.co64 || T.stco, wide = !!T.co64, nch = u32(mv, co.start + co.hdr + 4), coAt = co.start + co.hdr + 8;
        if (!runs.length || nch === 0) return [];
        var ranges = [], sample = 0, r = 0;
        for (var c = 1; c <= nch; c++) {
            while (r + 1 < runs.length && runs[r + 1][0] <= c) r++;
            var per = runs[r][1], bytes = 0;
            if (fixed) bytes = fixed * per;
            else for (var k = 0; k < per && sample + k < total; k++) bytes += u32(mv, sizesAt + (sample + k) * 4);
            sample += per;
            var off = wide ? u64(mv, coAt + (c - 1) * 8) : u32(mv, coAt + (c - 1) * 4);
            if (bytes) ranges.push([off, off + bytes]);
        }
        return ranges;
    }

    /**
     * Cleans a video. mode "all" removes every piece of metadata it can find; mode "gps" removes only the location.
     * The media data is never read or changed (except sensor tracks that carry GPS, whose samples are zeroed).
     */
    function clean(blob, opts) {
        opts = opts || {};
        var mode = opts.mode === 'gps' ? 'gps' : 'all';
        var eraseTelemetry = opts.eraseTelemetry !== false;
        var report = opts.onProgress || function () {};
        var pause = opts.yield || tick;
        return inspect(blob, { onProgress: function (f, l) { report(f * 0.7, l); } }).then(function (model) {
            return pause().then(function () {
                report(0.72, 'Rewriting the metadata boxes');
                var mv = new Uint8Array(model.mv), m = model.moov;
                var removed = [], warnings = [], edits = [];
                var removedIds = {};
                var file = model.size;

                function note(s) { if (removed.indexOf(s) < 0) removed.push(s); }

                if (mode === 'all') {
                    m.dates.forEach(function (d) { if (d.created || d.modified) { zeroDates(mv, d); note('creation and modification dates'); } });
                    m.udtas.forEach(function (u) { if (u.node.size > 8) { freeBox(mv, u.node); note('user data (device, software, GPS, titles)'); } });
                    m.metas.forEach(function (mt) {
                        if (mt.insideUdta) return; /* already wiped together with its udta */
                        freeBox(mv, mt.node); note('metadata items (keys and ilst)');
                    });
                    m.uuids.forEach(function (u) { if (!UUID_KEEP[u.id]) { freeBox(mv, u.node); note('vendor uuid boxes'); } });
                    m.tracks.forEach(function (t) {
                        if (t.handlerNode && t.handlerName) {
                            var nameAt = t.handlerNode.start + t.handlerNode.hdr + 24;
                            for (var i = nameAt; i < t.handlerNode.end; i++) mv[i] = 0;
                            note('handler names');
                        }
                    });
                } else {
                    m.udtas.forEach(function (u) {
                        readUdtaChildren(mv, u).forEach(function (c) {
                            if ((UDTA_NAMES[c.type] || [])[1] === 'location') { freeBox(mv, c.node); note('GPS location (udta)'); }
                        });
                    });
                    m.metas.forEach(function (mt) {
                        mt.items.forEach(function (it) {
                            var k = String(it.key || '').toLowerCase();
                            if (it.type === CR + 'xyz' || /location|gps|geo|iso6709/.test(k)) { freeBox(mv, it.node); note('GPS location (' + (it.key || it.type) + ')'); }
                        });
                    });
                }

                /* sensor tracks: erased when asked (all) or when they carry GPS (gps) */
                m.tracks.forEach(function (t) {
                    if (!t.telemetry) return;
                    var wanted = mode === 'all' ? eraseTelemetry : telemetryHasLocation(t);
                    if (!wanted) return;
                    if (model.fragmented) { warnings.push('Track ' + t.index + ' is a sensor track in a fragmented file and was left in place.'); return; }
                    var ranges = sampleRanges(mv, t);
                    if (!ranges) { warnings.push('Track ' + t.index + ' could not be erased (unusual layout).'); return; }
                    var bad = ranges.some(function (r) { return r[1] > file || r[0] < 0; });
                    if (bad) { warnings.push('Track ' + t.index + ' could not be erased (invalid sample offsets).'); return; }
                    ranges.forEach(function (r) { edits.push({ start: r[0], end: r[1], zero: true }); });
                    freeBox(mv, t.node);
                    removedIds[t.id] = true;
                    note('sensor track: ' + (CODEC_NAMES[t.codec] || t.codec || 'timed metadata'));
                });
                /* references to erased tracks */
                m.tracks.forEach(function (t) {
                    if (!t.tref || t.tref.type === 'free') return;
                    parseBoxes(mv, t.tref.start + t.tref.hdr, t.tref.end).forEach(function (rb) {
                        for (var o = rb.start + rb.hdr; o + 4 <= rb.end; o += 4) if (removedIds[u32(mv, o)]) { freeBox(mv, rb); break; }
                    });
                });

                /* top level boxes */
                var chain = Promise.resolve();
                model.topMeta.forEach(function (e) {
                    var b = e.node;
                    if (b.type === 'uuid' && UUID_KEEP[e.id]) return;
                    if (mode === 'all') {
                        edits.push({ start: b.start + 4, end: b.start + 8, data: new Uint8Array([102, 114, 101, 101]) }); /* "free" */
                        edits.push({ start: b.start + b.hdr, end: b.end, zero: true });
                        note(b.type === 'uuid' && e.id === UUID_XMP ? 'XMP metadata packet' : b.type === 'uuid' && e.id === UUID_C2PA ? 'content credentials (C2PA)' : 'top level metadata boxes');
                    } else if (b.type === 'uuid' && e.id === UUID_XMP && !e.truncated) {
                        chain = chain.then(function () {
                            return readRange(blob, b.start + b.hdr + 16, b.end).then(function (xml) {
                                var blank = blankXmpGps(xml);
                                if (blank) { edits.push({ start: b.start + b.hdr + 16, end: b.end, data: blank }); note('GPS location (XMP)'); }
                            });
                        });
                    }
                });
                var cut = -1;
                if (model.truncated) warnings.push('The last box of this file is cut short (an incomplete recording). It was left untouched.');
                else if (mode === 'all' && model.trailerStart >= 0) { cut = model.trailerStart; note('vendor data after the last box'); }

                return chain.then(function () {
                    var moov = find(model.top, 'moov');
                    edits.push({ start: moov.start, end: moov.end, data: mv });
                    return assemble(blob, edits, cut, removed, warnings, report, pause);
                });
            });
        });
    }

    var ZEROS = null;
    function zeroPart(n) { if (!ZEROS) ZEROS = new Uint8Array(1024 * 1024); return ZEROS.subarray(0, n); }

    /** Builds the output Blob from slices of the original and the patched ranges. */
    function assemble(blob, edits, cut, removed, warnings, report, pause) {
        var list = edits.slice().sort(function (a, b) { return a.start - b.start || a.end - b.end; });
        var parts = [], pos = 0, end = cut >= 0 ? cut : blob.size;
        for (var i = 0; i < list.length; i++) {
            var e = list[i];
            if (e.start >= end) continue;
            if (e.start < pos) {
                /* overlapping edits: keep the earlier one, skip the rest */
                if (e.end <= pos) continue;
                e = { start: pos, end: e.end, zero: e.zero, data: e.data ? e.data.subarray(pos - e.start) : null };
            }
            if (e.start > pos) parts.push(blob.slice(pos, e.start));
            if (e.zero) { for (var z = e.end - e.start; z > 0; z -= 1048576) parts.push(zeroPart(Math.min(z, 1048576))); }
            else parts.push(e.data);
            pos = e.end;
        }
        if (pos < end) parts.push(blob.slice(pos, end));
        return pause().then(function () {
            report(0.9, 'Building the clean copy');
            var out = new Blob(parts, { type: blob.type || 'video/mp4' });
            report(1, 'Done');
            return { blob: out, removed: removed, warnings: warnings, bytes: out.size };
        });
    }

    var Core = { analyze: analyze, clean: clean, formatSize: formatSize, parseIso6709: parseIso6709, MAX_FILES: MAX_FILES };
    if (typeof module !== 'undefined' && module.exports) module.exports = Core;
    root.OnlinePgpVideo = Core;

    if (typeof document === 'undefined') return;

    /* ===== Browser UI ===== */

    function $(id) { return document.getElementById(id); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; }
    function setStatus(type, msg) { var s = $('vmrStatus'); s.className = 'tool-status' + (type ? ' ' + type : ''); s.textContent = msg || ''; }
    function download(blob, name) {
        var url = URL.createObjectURL(blob), a = document.createElement('a');
        a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 120000);
    }
    function cleanName(name) {
        var m = /\.([A-Za-z0-9]{2,4})$/.exec(name || '');
        return (name || 'video').replace(/\.[^.]+$/, '') + '-clean.' + (m ? m[1].toLowerCase() : 'mp4');
    }
    function progressBar() {
        var wrap = el('div', 'vmr-progress'); wrap.setAttribute('role', 'progressbar');
        wrap.setAttribute('aria-valuemin', '0'); wrap.setAttribute('aria-valuemax', '100'); wrap.setAttribute('aria-valuenow', '0');
        var bar = el('div', 'vmr-progress-bar'), label = el('p', 'vmr-progress-label', '');
        wrap.appendChild(bar);
        var box = el('div', 'vmr-progress-box'); box.appendChild(wrap); box.appendChild(label);
        box.set = function (f, text) {
            var pct = Math.max(0, Math.min(100, Math.round(f * 100)));
            bar.style.width = pct + '%'; wrap.setAttribute('aria-valuenow', String(pct));
            label.textContent = (text || '') + ' (' + pct + '%)';
        };
        return box;
    }

    var items = [];

    function renderTable(rows) {
        var wrap = el('div', 'table-wrap exif-tags-wrap');
        var t = el('table', 'compare-table compare-table--stack exif-tags-table'); t.setAttribute('role', 'table');
        var thead = el('thead'); thead.setAttribute('role', 'rowgroup');
        var hr = el('tr'); hr.setAttribute('role', 'row');
        ['Tag', 'Source', 'Code', 'Value'].forEach(function (h) { var th = el('th', '', h); th.scope = 'col'; th.setAttribute('role', 'columnheader'); hr.appendChild(th); });
        thead.appendChild(hr); t.appendChild(thead);
        var tb = el('tbody'); tb.setAttribute('role', 'rowgroup');
        rows.forEach(function (r) {
            var tr = el('tr'); tr.setAttribute('role', 'row');
            var th = el('th', '', r.name); th.scope = 'row'; th.setAttribute('role', 'rowheader'); tr.appendChild(th);
            [['Source', r.src || '-'], ['Code', r.tag || '-'], ['Value', r.value]].forEach(function (c) { var td = el('td', c[0] === 'Value' ? 'exif-val' : '', c[1]); td.setAttribute('data-label', c[0]); td.setAttribute('role', 'cell'); tr.appendChild(td); });
            tb.appendChild(tr);
        });
        t.appendChild(tb); wrap.appendChild(t);
        return wrap;
    }
    function fieldList(fields) {
        var dl = el('dl', 'exif-fields');
        fields.forEach(function (f) {
            var row = el('div', 'exif-field' + (f.sensitive ? ' is-sensitive' : ''));
            row.appendChild(el('dt', '', f.label)); row.appendChild(el('dd', '', f.value)); dl.appendChild(row);
        });
        return dl;
    }

    function renderCard(item) {
        var rep = item.report, card = el('article', 'exif-card');
        item.card = card;
        var head = el('div', 'exif-card-head');
        var icon = el('div', 'vmr-icon'); icon.setAttribute('aria-hidden', 'true'); icon.textContent = 'MP4';
        head.appendChild(icon);
        var info = el('div', 'exif-card-info');
        info.appendChild(el('h3', 'exif-card-title', item.file.name));
        info.appendChild(el('p', 'exif-card-meta', formatSize(rep.bytes) + ', ' + rep.format + (rep.duration ? ', ' + fmtDuration(rep.duration) : '') + (rep.hasMetadata ? ', ' + rep.allTags.length + ' metadata item' + (rep.allTags.length === 1 ? '' : 's') : ', no metadata')));
        head.appendChild(info); card.appendChild(head);

        if (rep.gps) {
            var g = el('div', 'exif-gps-alert'); g.setAttribute('role', 'alert');
            g.appendChild(el('strong', '', 'GPS location found in this video. '));
            g.appendChild(document.createTextNode('Anyone who gets the original file can see where it was filmed: ' + rep.gps.text + (rep.gps.alt !== null ? ' (altitude ' + Math.round(rep.gps.alt) + ' m)' : '') + '. '));
            var a = el('a', '', 'Open this place on OpenStreetMap'); a.href = rep.gps.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
            g.appendChild(a); g.appendChild(document.createTextNode(' (opens a third party site).'));
            card.appendChild(g);
        } else if (rep.telemetryLocation) {
            var g2 = el('div', 'exif-gps-alert'); g2.setAttribute('role', 'alert');
            g2.appendChild(el('strong', '', 'Sensor track found. '));
            g2.appendChild(document.createTextNode('This video has a timed metadata track (for example GoPro, DJI or Android motion data) that may contain GPS positions for the whole recording.'));
            card.appendChild(g2);
        }
        if (!rep.hasMetadata) card.appendChild(el('p', 'exif-none', 'No hidden metadata found in this file. Videos exported or recompressed by messaging apps often have none.'));

        var infoBox = el('details', 'exif-section'); infoBox.open = true;
        infoBox.appendChild(el('summary', '', 'File information'));
        infoBox.appendChild(fieldList(rep.info));
        card.appendChild(infoBox);
        rep.groups.forEach(function (grp) {
            var d = el('details', 'exif-section' + (grp.id === 'location' ? ' is-gps' : '')); d.open = true;
            d.appendChild(el('summary', '', grp.title + ' (' + grp.fields.length + ')'));
            d.appendChild(fieldList(grp.fields)); card.appendChild(d);
        });
        if (rep.allTags.length) {
            var all = el('details', 'exif-section exif-alltags');
            all.appendChild(el('summary', '', 'All tags (' + rep.allTags.length + ')'));
            all.appendChild(renderTable(rep.allTags)); card.appendChild(all);
        }
        var actions = el('div', 'exif-card-actions');
        var btn = el('button', 'exif-clean-one', 'CLEAN THIS VIDEO'); btn.type = 'button';
        btn.addEventListener('click', function () { cleanItem(item); });
        item.cleanBtn = btn;
        actions.appendChild(btn); card.appendChild(actions);
        item.resultBox = el('div', 'exif-result'); item.resultBox.hidden = true; card.appendChild(item.resultBox);
        return card;
    }

    function currentOptions() {
        return { mode: document.querySelector('input[name="vmrMode"]:checked').value, eraseTelemetry: $('vmrTelemetry').checked };
    }

    function summaryOfRemaining(rep) {
        var names = rep.groups.map(function (g) { return g.title; });
        return names.length ? 'Still in the file: ' + names.join(', ') + '.' : 'No metadata left.';
    }

    function cleanItem(item) {
        if (item.busy) return Promise.resolve();
        item.busy = true; item.cleanBtn.disabled = true;
        var box = item.resultBox; box.hidden = false; box.innerHTML = ''; box.className = 'exif-result';
        var pb = progressBar(); box.appendChild(pb); pb.set(0, 'Starting');
        var opts = currentOptions();
        opts.onProgress = function (f, l) { pb.set(f, l); };
        return clean(item.file, opts).then(function (res) {
            return analyze(res.blob).then(function (after) {
                item.result = { name: cleanName(item.file.name), blob: res.blob };
                box.innerHTML = ''; box.className = 'exif-result is-done';
                box.appendChild(el('p', 'exif-result-title', 'Cleaned: ' + formatSize(item.file.size) + ' to ' + formatSize(res.blob.size) + '. ' + (opts.mode === 'gps' ? 'Only the GPS location was removed. Other metadata, such as device and dates, is still in the file. ' : '') + summaryOfRemaining(after)));
                if (res.removed.length) box.appendChild(el('p', 'exif-card-meta', 'Removed: ' + res.removed.join(', ') + '.'));
                res.warnings.forEach(function (w) { box.appendChild(el('p', 'exif-card-meta exif-bad', w)); });
                var dl = el('button', 'downloadButton exif-dl', 'DOWNLOAD CLEAN COPY'); dl.type = 'button';
                dl.addEventListener('click', function () { download(res.blob, item.result.name); });
                box.appendChild(dl);
            });
        }).catch(function (e) {
            item.result = null; box.innerHTML = ''; box.className = 'exif-result is-error';
            box.appendChild(el('p', 'exif-result-title', (e && e.message) || 'Cleaning failed.'));
        }).then(function () { item.busy = false; item.cleanBtn.disabled = false; });
    }

    function resetResults() {
        items.forEach(function (i) { i.result = null; if (i.resultBox && !i.busy) { i.resultBox.hidden = true; i.resultBox.innerHTML = ''; } });
    }

    function showError(file, msg) {
        var card = el('article', 'exif-card');
        card.appendChild(el('h3', 'exif-card-title', file.name));
        card.appendChild(el('p', 'exif-card-meta exif-bad', msg));
        $('vmrResults').appendChild(card);
    }

    function handleFiles(list) {
        var files = Array.prototype.slice.call(list || []);
        if (!files.length) return;
        if (files.length > MAX_FILES) files = files.slice(0, MAX_FILES);
        items = [];
        $('vmrResults').innerHTML = ''; $('vmrControls').hidden = true;
        if (files.length > 1) setTimeout(function () { var t = document.querySelector('.vmr-drop .file-dropzone-title'); if (t) t.textContent = files.length + ' videos selected'; }, 0);
        var pb = progressBar(), holder = $('vmrProgress'); holder.innerHTML = ''; holder.appendChild(pb); holder.hidden = false;
        var gps = 0, errors = 0, chain = Promise.resolve();
        setStatus('', 'Reading the video structure. The video itself is not loaded in memory.');
        files.forEach(function (file, idx) {
            chain = chain.then(function () {
                return analyze(file, { onProgress: function (f, l) { pb.set((idx + f) / files.length, (files.length > 1 ? file.name + ': ' : '') + l); } }).then(function (rep) {
                    var item = { file: file, report: rep, result: null };
                    if (rep.gps || rep.telemetryLocation) gps++;
                    items.push(item);
                    $('vmrResults').appendChild(renderCard(item));
                }).catch(function (e) { errors++; showError(file, e.message || 'Could not read this file.'); });
            });
        });
        chain.then(function () {
            holder.hidden = true;
            if (items.length) $('vmrControls').hidden = false;
            $('vmrCleanAll').hidden = items.length < 2;
            var msg = items.length + ' video' + (items.length === 1 ? '' : 's') + ' analyzed. Review the metadata below, then choose what to remove and click Clean.';
            if (gps) msg += ' ' + gps + ' contain' + (gps === 1 ? 's' : '') + ' a GPS location.';
            if (errors) msg += ' ' + errors + ' could not be read.';
            setStatus(items.length ? (gps ? 'warn' : 'success') : 'error', msg);
        });
    }

    function init() {
        var input = $('vmrInput');
        if (!input) return;
        input.addEventListener('change', function () { handleFiles(input.files); });
        document.addEventListener('drop', function (e) {
            var zone = e.target && e.target.closest ? e.target.closest('.vmr-drop') : null;
            if (!zone || !e.dataTransfer || !e.dataTransfer.files || !e.dataTransfer.files.length) return;
            e.preventDefault(); e.stopPropagation();
            var dz = zone.querySelector('.file-dropzone'); if (dz) dz.classList.remove('is-dragover');
            handleFiles(e.dataTransfer.files);
        }, true);
        $('vmrControls').addEventListener('change', function (e) {
            if (e.target && e.target.name === 'vmrMode') $('vmrTelemetryRow').hidden = e.target.value === 'gps';
            resetResults();
        });
        $('vmrCleanAll').addEventListener('click', function () {
            var chain = Promise.resolve();
            items.forEach(function (i) { chain = chain.then(function () { return cleanItem(i); }); });
        });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})(typeof window !== 'undefined' ? window : globalThis);
