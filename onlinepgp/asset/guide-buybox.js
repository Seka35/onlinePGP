/* Offer selector in the /guide/ buy box (Guide $9 or Guide + Practical Kit $14).
 * Progressive enhancement: without this file the main button keeps its default
 * link to the $9 guide checkout. With it, picking an option updates the button
 * text and its Whop checkout link, so analytics-events.js reads the right plan.
 * No cookies, no storage, no network request.
 */
(function () {
    'use strict';

    var boxes = document.querySelectorAll('[data-buybox]');
    if (!boxes.length) return;

    boxes.forEach(function (box) {
        var hero = box.closest('.guide-hero-text') || document;
        var cta = hero.querySelector('[data-buybox-cta]');
        var inputs = box.querySelectorAll('input[type="radio"][data-href]');
        if (!cta || !inputs.length) return;

        function apply(input) {
            var href = input.getAttribute('data-href');
            var label = input.getAttribute('data-cta');
            if (href) cta.setAttribute('href', href);
            if (label) cta.textContent = label;
            inputs.forEach(function (other) {
                var option = other.closest('.guide-offer-option');
                if (option) option.classList.toggle('is-selected', other.checked);
            });
        }

        function sync() {
            for (var i = 0; i < inputs.length; i++) {
                if (inputs[i].checked) { apply(inputs[i]); return; }
            }
        }

        box.addEventListener('change', function (event) {
            if (event.target && event.target.matches('input[type="radio"][data-href]')) apply(event.target);
        });
        // Back/forward cache can restore a checked radio without firing change.
        window.addEventListener('pageshow', sync);
        sync();
    });
})();
