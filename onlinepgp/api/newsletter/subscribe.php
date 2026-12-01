<?php
/**
 * POST /api/newsletter/subscribe.php
 * Fields: email, consent (must be checked), website (honeypot, must stay empty),
 * ts (time the form was shown, in ms, set by /asset/newsletter.js).
 * Sends a double opt-in email. The contact is only added to Resend after the
 * link in that email is clicked (see confirm.php).
 */
declare(strict_types=1);
define('OPGP_NEWSLETTER', true);
require __DIR__ . '/_lib.php';

nl_security_headers();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    nl_json(405, ['ok' => false, 'error' => 'Method not allowed.']);
}
if (!nl_origin_ok()) {
    nl_json(403, ['ok' => false, 'error' => 'Request rejected.']);
}

$in = $_POST;
if (empty($in) && stripos($_SERVER['CONTENT_TYPE'] ?? '', 'application/json') !== false) {
    $raw = file_get_contents('php://input', false, null, 0, 4096);
    $in = json_decode($raw ?: '', true) ?: [];
}

// Honeypot and time trap: bots fill every field and submit instantly.
$honeypot = trim((string) ($in['website'] ?? ''));
$ts = (int) floor(((float) ($in['ts'] ?? 0)) / 1000);
$age = time() - $ts;
if ($honeypot !== '' || $ts <= 0 || $age < NL_MIN_FILL_SECONDS || $age > NL_MAX_FORM_AGE) {
    nl_json(400, ['ok' => false, 'error' => 'Request rejected. Please reload the page and try again.']);
}

$consent = (string) ($in['consent'] ?? '');
if (!in_array($consent, ['1', 'on', 'true', 'yes'], true)) {
    nl_json(422, ['ok' => false, 'error' => 'Please tick the box to confirm you want the weekly email.']);
}

$email = nl_normalize_email((string) ($in['email'] ?? ''));
if ($email === null) {
    nl_json(422, ['ok' => false, 'error' => 'Please enter a valid email address.']);
}

if (nl_config() === null) {
    nl_json(503, ['ok' => false, 'error' => 'The newsletter is not available right now. Please try again later.']);
}

// Limits: 5 requests per IP per hour, 3 confirmation emails per address per day,
// 200 confirmation emails per day for the whole site.
if (!nl_rate_limit('ip', nl_client_ip(), 5, 3600)
    || !nl_rate_limit('email', $email, 3, 86400)
    || !nl_rate_limit('global', 'all', 200, 86400)) {
    nl_json(429, ['ok' => false, 'error' => 'Too many requests. Please try again later.']);
}

[$status] = nl_resend('POST', '/emails', nl_confirmation_email($email, nl_confirm_url($email)));
if ($status < 200 || $status >= 300) {
    error_log('[newsletter] confirmation email failed, Resend HTTP ' . $status);
    nl_json(502, ['ok' => false, 'error' => 'We could not send the confirmation email. Please try again later.']);
}

// Same answer whether or not the address is already subscribed (no list enumeration).
nl_json(200, ['ok' => true, 'message' => 'Almost done. Check your inbox and click the link to confirm your subscription.']);
