<?php
/**
 * GET /api/checklist/confirm.php?e=<base64url email>&x=<expiry>&s=<HMAC>
 * Verifies the signed link, stores the contact in the Resend segment
 * "onlinePGP Checklist", sends the delivery email and redirects to the "ready" page.
 */
declare(strict_types=1);
define('OPGP_CHECKLIST', true);
require __DIR__ . '/_lib.php';

nl_security_headers();

if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)) {
    header('Allow: GET');
    http_response_code(405);
    exit;
}
if (nl_config() === null) {
    cl_redirect('/guide/checklist/link-invalid/?reason=unavailable');
}

$email = nl_b64url_decode((string) ($_GET['e'] ?? ''));
$expires = (int) ($_GET['x'] ?? 0);
$sig = (string) ($_GET['s'] ?? '');

if ($email === '' || $expires <= 0 || $sig === '' || !hash_equals(cl_sign('cl-confirm', $email . '|' . $expires), $sig)) {
    cl_redirect('/guide/checklist/link-invalid/');
}
if ($expires < time()) {
    cl_redirect('/guide/checklist/link-invalid/?reason=expired');
}
// HEAD requests (link scanners) never change anything.
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'HEAD') {
    http_response_code(200);
    exit;
}
if (!nl_rate_limit('cl-confirm', nl_client_ip(), 20, 3600)) {
    http_response_code(429);
    exit;
}

$segment = CL_SEGMENT_ID;
[$status] = nl_resend('POST', '/contacts', [
    'email' => $email,
    'unsubscribed' => false,
    'segments' => [['id' => $segment]],
]);
if ($status < 200 || $status >= 300) {
    // The contact probably exists already: make sure it is subscribed and in the segment.
    $enc = rawurlencode($email);
    [$s1] = nl_resend('PATCH', '/contacts/' . $enc, ['unsubscribed' => false]);
    [$s2] = nl_resend('POST', '/contacts/' . $enc . '/segments/' . $segment);
    $ok1 = $s1 >= 200 && $s1 < 300;
    $ok2 = ($s2 >= 200 && $s2 < 300) || $s2 === 409;
    if (!$ok1 || !$ok2) {
        error_log('[checklist] confirm failed, Resend HTTP ' . $status . '/' . $s1 . '/' . $s2);
        cl_redirect('/guide/checklist/link-invalid/?reason=error');
    }
}

// One delivery email per address per day, even if the link is clicked again.
$idem = 'cl-delivery-' . hash('sha256', $email) . '-' . gmdate('Ymd');
[$sent] = nl_resend('POST', '/emails', cl_delivery_email($email), $idem);
if ($sent < 200 || $sent >= 300) {
    error_log('[checklist] delivery email failed, Resend HTTP ' . $sent);
}

// The token goes in the URL fragment, so it never reaches server logs or referrers.
cl_redirect('/guide/checklist/ready/#t=' . cl_download_token(CL_DL_TTL_PAGE));
