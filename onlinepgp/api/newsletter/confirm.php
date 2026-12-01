<?php
/**
 * GET /api/newsletter/confirm.php?e=<base64url email>&x=<expiry>&s=<HMAC>
 * Verifies the signed link from the confirmation email, then adds the address
 * to the Resend segment "OnlinePGP Security Watch" (unsubscribed = false).
 */
declare(strict_types=1);
define('OPGP_NEWSLETTER', true);
require __DIR__ . '/_lib.php';

nl_security_headers();

if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)) {
    header('Allow: GET');
    http_response_code(405);
    exit;
}
if (nl_config() === null) {
    nl_redirect('/newsletter/link-invalid/?reason=unavailable');
}

$email = nl_b64url_decode((string) ($_GET['e'] ?? ''));
$expires = (int) ($_GET['x'] ?? 0);
$sig = (string) ($_GET['s'] ?? '');

if ($email === '' || $expires <= 0 || $sig === '' || !hash_equals(nl_sign($email, $expires), $sig)) {
    nl_redirect('/newsletter/link-invalid/');
}
if ($expires < time()) {
    nl_redirect('/newsletter/link-invalid/?reason=expired');
}
// HEAD requests (link scanners) never change anything.
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'HEAD') {
    http_response_code(200);
    exit;
}
if (!nl_rate_limit('confirm', nl_client_ip(), 20, 3600)) {
    http_response_code(429);
    exit;
}

$segment = NL_SEGMENT_ID;
[$status, $body] = nl_resend('POST', '/contacts', [
    'email' => $email,
    'unsubscribed' => false,
    'segments' => [['id' => $segment]],
]);

if ($status < 200 || $status >= 300) {
    // The contact probably exists already: resubscribe it and add it to the segment.
    $enc = rawurlencode($email);
    [$s1] = nl_resend('PATCH', '/contacts/' . $enc, ['unsubscribed' => false]);
    [$s2] = nl_resend('POST', '/contacts/' . $enc . '/segments/' . $segment);
    $ok1 = $s1 >= 200 && $s1 < 300;
    $ok2 = ($s2 >= 200 && $s2 < 300) || $s2 === 409;
    if (!$ok1 || !$ok2) {
        error_log('[newsletter] confirm failed, Resend HTTP ' . $status . '/' . $s1 . '/' . $s2);
        nl_redirect('/newsletter/link-invalid/?reason=error');
    }
}

nl_redirect('/newsletter/confirmed/');
