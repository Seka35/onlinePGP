(function () {
    'use strict';

    var TITLE_EMPTY = 'Choose a file or drag it here';

    var ICON_UPLOAD = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 16V5"/><path d="M8 9l4-4 4 4"/><path d="M5 19h14"/></svg>';
    var ICON_FILE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 3.5h7l5 5V20.5a1.5 1.5 0 0 1-1.5 1.5h-10.5A1.5 1.5 0 0 1 5.5 20.5v-15A2 2 0 0 1 7.5 3.5Z"/><path d="M14 3.5V9h5.5"/><path d="M9 13.5h6M9 17h4"/></svg>';

    function formatSize(bytes) {
        if (typeof bytes !== 'number' || bytes < 0) return '';
        if (bytes < 1024) return bytes + ' B';
        if (bytes < 1024 * 1024) {
            var kb = bytes / 1024;
            return (kb < 10 ? kb.toFixed(1) : Math.round(kb)) + ' KB';
        }
        var mb = bytes / (1024 * 1024);
        return (mb < 10 ? mb.toFixed(1) : Math.round(mb)) + ' MB';
    }

    function isAccepted(input, file) {
        var accept = (input.getAttribute('accept') || '').trim();
        if (!accept) return true;
        var name = (file.name || '').toLowerCase();
        var type = (file.type || '').toLowerCase();
        return accept.split(',').some(function (rule) {
            rule = rule.trim().toLowerCase();
            if (!rule) return false;
            if (rule.charAt(0) === '.') return name.slice(-rule.length) === rule;
            if (rule.charAt(rule.length - 1) === '*' && rule.indexOf('/') !== -1) {
                return type.indexOf(rule.slice(0, rule.length - 1)) === 0;
            }
            return type === rule;
        });
    }

    function assignFiles(input, files) {
        if (!files || !files.length) return;
        var chosen = files[0];
        if (!isAccepted(input, chosen)) return;
        try {
            var dt = new DataTransfer();
            dt.items.add(chosen);
            input.files = dt.files;
        } catch (err) {
            return;
        }
        input.dispatchEvent(new Event('change', { bubbles: true }));
    }

    function enhance(input) {
        if (input.closest('.file-dropzone')) return;

        var zone = document.createElement('div');
        zone.className = 'file-dropzone';

        var hint = input.getAttribute('aria-label') || 'No file selected yet';
        input.style.margin = '0';

        input.parentNode.insertBefore(zone, input);
        zone.appendChild(input);

        var ui = document.createElement('div');
        ui.className = 'file-dropzone-ui';
        ui.setAttribute('aria-hidden', 'true');

        var icon = document.createElement('div');
        icon.className = 'file-dropzone-icon';
        icon.innerHTML = ICON_UPLOAD;

        var copy = document.createElement('div');
        copy.className = 'file-dropzone-copy';

        var title = document.createElement('p');
        title.className = 'file-dropzone-title';
        title.textContent = TITLE_EMPTY;

        var meta = document.createElement('p');
        meta.className = 'file-dropzone-meta';
        meta.textContent = hint;

        copy.appendChild(title);
        copy.appendChild(meta);
        ui.appendChild(icon);
        ui.appendChild(copy);
        zone.appendChild(ui);

        function refresh() {
            var file = input.files && input.files[0];
            zone.classList.toggle('is-filled', !!file);
            if (file) {
                title.textContent = file.name;
                title.setAttribute('title', file.name);
                meta.textContent = formatSize(file.size);
                icon.innerHTML = ICON_FILE;
            } else {
                title.textContent = TITLE_EMPTY;
                title.removeAttribute('title');
                meta.textContent = hint;
                icon.innerHTML = ICON_UPLOAD;
            }
        }

        input.addEventListener('change', refresh);

        var dragDepth = 0;
        zone.addEventListener('dragenter', function (event) {
            event.preventDefault();
            dragDepth += 1;
            zone.classList.add('is-dragover');
        });
        zone.addEventListener('dragover', function (event) {
            event.preventDefault();
            if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
        });
        zone.addEventListener('dragleave', function () {
            dragDepth = Math.max(0, dragDepth - 1);
            if (!dragDepth) zone.classList.remove('is-dragover');
        });
        zone.addEventListener('drop', function (event) {
            event.preventDefault();
            dragDepth = 0;
            zone.classList.remove('is-dragover');
            if (event.dataTransfer && event.dataTransfer.files) {
                assignFiles(input, event.dataTransfer.files);
            }
        });

        refresh();
    }

    function init() {
        document.querySelectorAll('input[type="file"]').forEach(enhance);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
