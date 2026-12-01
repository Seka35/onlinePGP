<?php
/**
 * One-time setup: writes the private newsletter config OUTSIDE the web root.
 * POST setup_token=<token> resend_api_key=<key>
 * Only the SHA-256 of the one-time token is stored here. Once the config file
 * exists, this endpoint refuses every request (HTTP 410). It is removed from the
 * repository right after the first successful setup.
 */
declare(strict_types=1);
define('OPGP_NEWSLETTER', true);
require __DIR__ . '/_lib.php';

const SETUP_TOKEN_SHA256 = '4068bfa6a0d6cbd86706cdc0f7d641e80a95b90e2c5dd69f0f1abfcda79e2b0f';

nl_security_headers();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    nl_json(405, ['ok' => false]);
}
$dir = nl_private_dir();
$file = $dir . '/newsletter-config.php';
if (is_file($file)) {
    nl_json(410, ['ok' => false, 'error' => 'already configured']);
}
if (!nl_rate_limit('setup', nl_client_ip(), 5, 3600)) {
    nl_json(429, ['ok' => false]);
}
$token = (string) ($_POST['setup_token'] ?? '');
if ($token === '' || !hash_equals(SETUP_TOKEN_SHA256, hash('sha256', $token))) {
    nl_json(403, ['ok' => false]);
}
$key = trim((string) ($_POST['resend_api_key'] ?? ''));
if (!preg_match('/^re_[A-Za-z0-9_]{10,200}$/', $key)) {
    nl_json(422, ['ok' => false, 'error' => 'bad key format']);
}
if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
    nl_json(500, ['ok' => false, 'error' => 'cannot create private dir']);
}
@chmod($dir, 0700);
$docroot = realpath($_SERVER['DOCUMENT_ROOT'] ?? '') ?: '';
$real = realpath($dir) ?: $dir;
$outside = $docroot !== '' && strpos($real . '/', rtrim($docroot, '/') . '/') !== 0;
if (!$outside) {
    nl_json(500, ['ok' => false, 'error' => 'private dir is not outside the web root']);
}
$cfg = "<?php\n// OnlinePGP newsletter secrets. Never commit or publish this file.\nreturn " . var_export([
    'resend_api_key' => $key,
    'hmac_secret' => bin2hex(random_bytes(32)),
    'created' => gmdate('c'),
], true) . ";\n";
$tmp = $file . '.tmp';
$old = umask(077);
$written = file_put_contents($tmp, $cfg, LOCK_EX);
umask($old);
if ($written === false || !rename($tmp, $file)) {
    @unlink($tmp);
    nl_json(500, ['ok' => false, 'error' => 'cannot write config']);
}
@chmod($file, 0600);
@file_put_contents($dir . '/.htaccess', "Require all denied\n");

// Check the key can read the segment (needs contacts access). Only the status code is returned.
[$st] = nl_resend('GET', '/segments/' . NL_SEGMENT_ID);
nl_json(200, [
    'ok' => true,
    'php_version' => PHP_VERSION,
    'curl' => function_exists('curl_init'),
    'outside_web_root' => true,
    'resend_segment_check' => $st,
]);
