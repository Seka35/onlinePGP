<?php
/**
 * OnlinePGP Security Watch newsletter: shared helpers.
 *
 * No database. Secrets (Resend API key, HMAC secret) live in a PHP config file
 * OUTSIDE the web root, next to public_html:
 *   ~/domains/onlinepgp.com/onlinepgp-private/newsletter-config.php
 * The FTP deploy only writes inside public_html, so it never touches that folder.
 * Rate-limit counters are small JSON files in the same private folder.
 */
declare(strict_types=1);

if (!defined('OPGP_NEWSLETTER')) {
    http_response_code(404);
    exit;
}

const NL_SITE = 'https://onlinepgp.com';
const NL_ALLOWED_ORIGINS = ['https://onlinepgp.com', 'https://www.onlinepgp.com'];
const NL_SEGMENT_ID = '59b5b070-e3db-4a56-a79d-f86ab375d9f8'; // Resend segment "OnlinePGP Security Watch"
const NL_FROM = 'OnlinePGP Security Watch <contact@onlinepgp.com>';
const NL_REPLY_TO = 'contact@onlinepgp.com';
const NL_TOKEN_TTL = 172800; // confirmation links are valid for 48 hours
const NL_MIN_FILL_SECONDS = 3; // time trap: humans need a few seconds to fill the form
const NL_MAX_FORM_AGE = 86400;

function nl_private_dir(): string
{
    // __DIR__ = .../public_html/api/newsletter, so three levels up is the site folder.
    return dirname(__DIR__, 3) . '/onlinepgp-private';
}

function nl_config(): ?array
{
    static $cfg = null;
    if ($cfg !== null) {
        return $cfg;
    }
    $file = nl_private_dir() . '/newsletter-config.php';
    if (!is_file($file)) {
        return null;
    }
    $data = include $file;
    if (!is_array($data) || empty($data['resend_api_key']) || empty($data['hmac_secret'])) {
        return null;
    }
    $cfg = $data;
    return $cfg;
}

function nl_security_headers(): void
{
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, max-age=0');
    header('Referrer-Policy: no-referrer');
    header('X-Robots-Tag: noindex, nofollow');
    header('X-Frame-Options: DENY');
}

function nl_json(int $status, array $payload): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    exit;
}

function nl_redirect(string $path): void
{
    header('Location: ' . NL_SITE . $path, true, 303);
    exit;
}

function nl_origin_ok(): bool
{
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    if ($origin !== '') {
        return in_array($origin, NL_ALLOWED_ORIGINS, true);
    }
    $ref = $_SERVER['HTTP_REFERER'] ?? '';
    if ($ref !== '') {
        $p = parse_url($ref);
        $o = ($p['scheme'] ?? '') . '://' . ($p['host'] ?? '');
        return in_array($o, NL_ALLOWED_ORIGINS, true);
    }
    // Some privacy tools strip both headers. The honeypot, time trap and rate limits still apply.
    return true;
}

function nl_b64url_encode(string $s): string
{
    return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
}

function nl_b64url_decode(string $s): string
{
    $d = base64_decode(strtr($s, '-_', '+/'), true);
    return $d === false ? '' : $d;
}

function nl_normalize_email(string $email): ?string
{
    $email = strtolower(trim($email));
    if ($email === '' || strlen($email) > 254 || preg_match('/[\s<>"\',;\\\\]/', $email)) {
        return null;
    }
    if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
        return null;
    }
    $domain = substr(strrchr($email, '@'), 1);
    if ($domain === '' || strpos($domain, '.') === false) {
        return null;
    }
    if (preg_match('/\.(test|example|invalid|localhost|local)$/', $domain)) {
        return null;
    }
    $ascii = function_exists('idn_to_ascii') ? (idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $domain) : $domain;
    if (function_exists('checkdnsrr') && !checkdnsrr($ascii . '.', 'MX') && !checkdnsrr($ascii . '.', 'A') && !checkdnsrr($ascii . '.', 'AAAA')) {
        return null;
    }
    return $email;
}

function nl_sign(string $email, int $expires): string
{
    $cfg = nl_config();
    return nl_b64url_encode(hash_hmac('sha256', 'confirm|' . $email . '|' . $expires, $cfg['hmac_secret'], true));
}

function nl_confirm_url(string $email): string
{
    $expires = time() + NL_TOKEN_TTL;
    return NL_SITE . '/api/newsletter/confirm.php?e=' . nl_b64url_encode($email)
        . '&x=' . $expires . '&s=' . nl_sign($email, $expires);
}

/**
 * Sliding-window rate limit stored in one small JSON file per key.
 * Returns true when the request is allowed (and records it).
 */
function nl_rate_limit(string $bucket, string $key, int $max, int $window): bool
{
    $dir = nl_private_dir() . '/ratelimit';
    if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
        return true; // never block real users because of a storage problem
    }
    $file = $dir . '/' . $bucket . '-' . hash('sha256', $key) . '.json';
    $fh = @fopen($file, 'c+');
    if ($fh === false) {
        return true;
    }
    flock($fh, LOCK_EX);
    $raw = stream_get_contents($fh);
    $now = time();
    $hits = array_values(array_filter(json_decode($raw ?: '[]', true) ?: [], fn($t) => is_int($t) && $t > $now - $window));
    $allowed = count($hits) < $max;
    if ($allowed) {
        $hits[] = $now;
    }
    ftruncate($fh, 0);
    rewind($fh);
    fwrite($fh, json_encode($hits));
    flock($fh, LOCK_UN);
    fclose($fh);
    // Occasionally remove stale counters so the folder stays small.
    if (random_int(1, 50) === 1) {
        foreach (glob($dir . '/*.json') ?: [] as $f) {
            if (@filemtime($f) < $now - 172800) {
                @unlink($f);
            }
        }
    }
    return $allowed;
}

function nl_client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $fwd = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
    if ($fwd !== '') {
        $first = trim(explode(',', $fwd)[0]);
        if (filter_var($first, FILTER_VALIDATE_IP)) {
            $ip .= '|' . $first;
        }
    }
    return $ip;
}

/**
 * Minimal Resend REST client. Returns [status, decoded body].
 */
function nl_resend(string $method, string $path, ?array $body = null, ?string $idempotencyKey = null): array
{
    $cfg = nl_config();
    $headers = [
        'Authorization: Bearer ' . $cfg['resend_api_key'],
        'Content-Type: application/json',
        'User-Agent: onlinepgp-newsletter/1.0',
    ];
    if ($idempotencyKey !== null) {
        $headers[] = 'Idempotency-Key: ' . $idempotencyKey;
    }
    $url = 'https://api.resend.com' . $path;
    $payload = $body === null ? null : json_encode($body, JSON_UNESCAPED_SLASHES);
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_CONNECTTIMEOUT => 8,
        ]);
        if ($payload !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
        }
        $resp = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
    } else {
        $ctx = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $headers),
            'content' => $payload ?? '',
            'timeout' => 15,
            'ignore_errors' => true,
        ]]);
        $resp = @file_get_contents($url, false, $ctx);
        $status = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
                $status = (int) $m[1];
            }
        }
    }
    $decoded = is_string($resp) ? json_decode($resp, true) : null;
    return [$status, is_array($decoded) ? $decoded : []];
}

function nl_confirmation_email(string $email, string $url): array
{
    $safeUrl = htmlspecialchars($url, ENT_QUOTES, 'UTF-8');
    $html = <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="color-scheme" content="dark">
<meta name="supported-color-schemes" content="dark">
<title>Confirm your Security Watch subscription</title>
</head>
<body style="margin:0;padding:0;background-color:#0b1118;color:#f1f5f9;font-family:Inter,'Segoe UI',Roboto,Arial,Helvetica,sans-serif;">
<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;font-size:1px;line-height:1px;color:#0b1118;">One click to confirm your weekly OnlinePGP Security Watch recap.</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0b1118" style="background-color:#0b1118;">
<tr><td align="center" style="padding-top:28px;padding-right:12px;padding-bottom:32px;padding-left:12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:600px;">
<tr><td style="padding-top:0;padding-right:4px;padding-bottom:18px;padding-left:4px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
<td valign="middle"><a href="https://onlinepgp.com/" style="text-decoration:none;color:#f1f5f9;"><img src="https://onlinepgp.com/static/email/logo.png" width="34" height="34" alt="OnlinePGP" border="0" style="display:inline-block;vertical-align:middle;border-radius:8px;border:0;"><span style="vertical-align:middle;padding-left:10px;font-size:20px;line-height:24px;font-weight:700;color:#f1f5f9;">OnlinePGP</span></a></td>
<td valign="middle" align="right" style="font-size:12px;line-height:16px;letter-spacing:1px;text-transform:uppercase;font-weight:700;color:#34d399;">Security Watch</td>
</tr></table>
</td></tr>
<tr><td bgcolor="#111a24" style="background-color:#111a24;border:1px solid #1d6b52;border-radius:18px;padding-top:30px;padding-right:28px;padding-bottom:30px;padding-left:28px;">
<div style="height:4px;width:64px;line-height:4px;font-size:4px;background-color:#10b981;background-image:linear-gradient(135deg,#10b981 0%,#34d399 100%);border-radius:4px;">&nbsp;</div>
<h1 style="margin-top:22px;margin-right:0;margin-bottom:14px;margin-left:0;font-size:24px;line-height:31px;font-weight:700;color:#f1f5f9;">Confirm your subscription</h1>
<p style="margin-top:0;margin-right:0;margin-bottom:14px;margin-left:0;font-size:15px;line-height:24px;color:#cbd5e1;">Someone (hopefully you) asked to receive the weekly <strong style="color:#f1f5f9;">Security Watch</strong> recap from OnlinePGP.com at this address. Click the button to confirm.</p>
<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin-top:8px;margin-bottom:22px;"><tr><td align="center" bgcolor="#10b981" style="background-color:#10b981;background-image:linear-gradient(135deg,#10b981 0%,#34d399 100%);border-radius:12px;">
<a href="{$safeUrl}" style="display:inline-block;padding-top:13px;padding-right:26px;padding-bottom:13px;padding-left:26px;font-size:15px;line-height:20px;font-weight:700;color:#04130d;text-decoration:none;">Confirm my subscription</a>
</td></tr></table>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0d151e" style="background-color:#0d151e;border:1px solid #223040;border-radius:12px;">
<tr><td style="padding-top:16px;padding-right:18px;padding-bottom:16px;padding-left:18px;">
<p style="margin-top:0;margin-right:0;margin-bottom:6px;margin-left:0;font-size:12px;line-height:16px;letter-spacing:1px;text-transform:uppercase;font-weight:700;color:#34d399;">What you will get</p>
<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:14px;line-height:21px;color:#94a3b8;">One short email per week: actively exploited vulnerabilities, critical CVEs and what to patch first, in plain English. Every email has a one-click unsubscribe link.</p>
</td></tr></table>
<p style="margin-top:18px;margin-right:0;margin-bottom:8px;margin-left:0;font-size:13px;line-height:20px;color:#94a3b8;">This link expires in 48 hours. If you did not ask for this, ignore this email: you will not be added to the list.</p>
<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:12px;line-height:18px;color:#64748b;word-break:break-all;">Button not working? Copy this link into your browser:<br><a href="{$safeUrl}" style="color:#34d399;text-decoration:none;">{$safeUrl}</a></p>
</td></tr>
<tr><td align="center" style="padding-top:22px;padding-right:8px;padding-bottom:0;padding-left:8px;">
<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:12px;line-height:19px;color:#64748b;">OnlinePGP &middot; Client-side PGP tools in your browser &middot; <a href="https://onlinepgp.com/privacy/#newsletter" style="color:#94a3b8;">Privacy policy</a></p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
HTML;
    $text = "OnlinePGP Security Watch\n\n"
        . "Someone (hopefully you) asked to receive the weekly Security Watch recap from OnlinePGP.com at this address.\n\n"
        . "Confirm your subscription:\n{$url}\n\n"
        . "This link expires in 48 hours. If you did not ask for this, ignore this email and you will not be added to the list.\n\n"
        . "Privacy policy: https://onlinepgp.com/privacy/#newsletter\n";
    return [
        'from' => NL_FROM,
        'to' => [$email],
        'reply_to' => NL_REPLY_TO,
        'subject' => 'Confirm your OnlinePGP Security Watch subscription',
        'html' => $html,
        'text' => $text,
        'tags' => [['name' => 'category', 'value' => 'newsletter_confirm']],
    ];
}
