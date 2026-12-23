<?php
/**
 * POST /api/checklist/subscribe.php
 * Fields: email, consent (must be checked), website (honeypot, must stay empty),
 * ts (ms timestamp set by /asset/checklist.js, optional so the plain form works without JS).
 * Sends a confirmation email. Nothing is stored until the link in it is clicked.
 * Answers JSON for the fetch enhancement, and a 303 redirect for a plain form post.
 */
declare(strict_types=1);
define('OPGP_CHECKLIST', true);
require __DIR__ . '/_lib.php';

nl_security_headers();

$json = cl_wants_json();
$fail = function (int $status, string $message) use ($json): void {
    if ($json) {
        nl_json($status, ['ok' => false, 'error' => $message]);
    }
    cl_redirect('/guide/checklist/problem/');
};

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    nl_json(405, ['ok' => false, 'error' => 'Method not allowed.']);
}
if (!nl_origin_ok()) {
    $fail(403, 'Request rejected.');
}

$in = $_POST;
if (empty($in) && stripos($_SERVER['CONTENT_TYPE'] ?? '', 'application/json') !== false) {
    $raw = file_get_contents('php://input', false, null, 0, 4096);
    $in = json_decode($raw ?: '', true) ?: [];
}

$success = function () use ($json): void {
    if ($json) {
        nl_json(200, ['ok' => true, 'message' => 'Almost done. Check your inbox and click the link to get your checklist. Don\'t see it? Check your Promotions or Spam folder.']);
    }
    cl_redirect('/guide/checklist/sent/');
};

// Honeypot: bots fill every field. Answer as if it worked so they learn nothing.
if (trim((string) ($in['website'] ?? '')) !== '') {
    $success();
}
// Time trap, only when the page script provided a timestamp (a plain form post has none).
if (isset($in['ts']) && (string) $in['ts'] !== '') {
    $age = time() - (int) floor(((float) $in['ts']) / 1000);
    if ($age < NL_MIN_FILL_SECONDS || $age > NL_MAX_FORM_AGE) {
        $fail(400, 'Request rejected. Please reload the page and try again.');
    }
}

if (!in_array((string) ($in['consent'] ?? ''), ['1', 'on', 'true', 'yes'], true)) {
    $fail(422, 'Please tick the box to confirm you want the checklist and the occasional emails.');
}

$email = nl_normalize_email((string) ($in['email'] ?? ''));
if ($email === null) {
    $fail(422, 'Please enter a valid email address.');
}

if (nl_config() === null) {
    $fail(503, 'The checklist is not available right now. Please try again later.');
}

// Limits: 5 requests per IP per hour, 3 emails per address per day, 200 per day for the whole site.
if (!nl_rate_limit('cl-ip', nl_client_ip(), 5, 3600)
    || !nl_rate_limit('cl-email', $email, 3, 86400)
    || !nl_rate_limit('cl-global', 'all', 200, 86400)) {
    $fail(429, 'Too many requests. Please try again later.');
}

[$status] = nl_resend('POST', '/emails', cl_confirmation_email($email, cl_confirm_url($email)));
if ($status < 200 || $status >= 300) {
    error_log('[checklist] confirmation email failed, Resend HTTP ' . $status);
    $fail(502, 'We could not send the email. Please try again later.');
}

// Same answer whether or not the address is already on the list (no list enumeration).
$success();
