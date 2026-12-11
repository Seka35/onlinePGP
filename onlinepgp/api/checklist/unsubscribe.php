<?php
/**
 * /api/checklist/unsubscribe.php?e=<base64url email>&s=<HMAC>
 * GET  : shows a page with one button (scanners that open links cannot unsubscribe anyone).
 * POST : removes the address from the Resend segment "onlinePGP Checklist". Also answers the
 *        one click POST of mail clients (RFC 8058, header List-Unsubscribe-Post).
 */
declare(strict_types=1);
define('OPGP_CHECKLIST', true);
require __DIR__ . '/_lib.php';

nl_security_headers();
header('Content-Type: text/html; charset=utf-8');

function cl_page(string $title, string $inner): void
{
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">'
        . '<meta name="robots" content="noindex, nofollow"><meta name="color-scheme" content="dark"><title>' . $title . ' - OnlinePGP.com</title></head>'
        . '<body style="margin:0;background:#0b1118;color:#f1f5f9;font-family:Inter,\'Segoe UI\',Roboto,Arial,sans-serif;">'
        . '<main style="max-width:480px;margin:12vh auto 0;padding:0 20px;"><div style="background:#111a24;border:1px solid #223040;border-radius:16px;padding:28px 24px;">'
        . '<h1 style="margin:0 0 14px;font-size:22px;line-height:1.3;">' . $title . '</h1>' . $inner
        . '<p style="margin:18px 0 0;font-size:14px;"><a href="https://onlinepgp.com/" style="color:#34d399;">Back to OnlinePGP.com</a></p>'
        . '</div></main></body></html>';
    exit;
}

$method = $_SERVER['REQUEST_METHOD'] ?? '';
if (!in_array($method, ['GET', 'HEAD', 'POST'], true)) {
    header('Allow: GET, POST');
    http_response_code(405);
    exit;
}
if (nl_config() === null) {
    http_response_code(503);
    cl_page('Unavailable', '<p style="color:#cbd5e1;">This page is not available right now. Please try again later or write to contact@onlinepgp.com.</p>');
}

$email = nl_b64url_decode((string) ($_GET['e'] ?? ''));
$sig = (string) ($_GET['s'] ?? '');
if ($email === '' || $sig === '' || !hash_equals(cl_unsub_sig($email), $sig)) {
    http_response_code(400);
    cl_page('Link not valid', '<p style="color:#cbd5e1;">This unsubscribe link is not valid. Write to contact@onlinepgp.com and we will remove your address.</p>');
}

if ($method !== 'POST') {
    $e = htmlspecialchars((string) ($_GET['e'] ?? ''), ENT_QUOTES, 'UTF-8');
    $s = htmlspecialchars($sig, ENT_QUOTES, 'UTF-8');
    cl_page('Unsubscribe', '<p style="color:#cbd5e1;line-height:1.6;">Stop receiving emails about the guide and privacy tips from OnlinePGP.com?</p>'
        . '<form method="post" action="/api/checklist/unsubscribe.php?e=' . $e . '&amp;s=' . $s . '">'
        . '<button type="submit" style="background:#10b981;color:#04130d;border:0;border-radius:12px;padding:13px 26px;font-size:15px;font-weight:700;cursor:pointer;">Unsubscribe</button></form>');
}

if (!nl_rate_limit('cl-unsub', nl_client_ip(), 30, 3600)) {
    http_response_code(429);
    cl_page('Too many requests', '<p style="color:#cbd5e1;">Please try again later.</p>');
}
[$status] = nl_resend('DELETE', '/contacts/' . rawurlencode($email) . '/segments/' . CL_SEGMENT_ID);
// 404 means the address is not on the list (already removed): same outcome for the person.
if (($status < 200 || $status >= 300) && $status !== 404) {
    error_log('[checklist] unsubscribe failed, Resend HTTP ' . $status);
    http_response_code(502);
    cl_page('Something went wrong', '<p style="color:#cbd5e1;">We could not unsubscribe you. Please write to contact@onlinepgp.com and we will do it by hand.</p>');
}
cl_page('You are unsubscribed', '<p style="color:#cbd5e1;line-height:1.6;">Done. You will not get more emails about the guide and privacy tips. The free tools on the site stay free.</p>');
