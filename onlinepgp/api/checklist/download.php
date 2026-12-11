<?php
/**
 * GET /api/checklist/download.php?t=<expiry>.<signature>
 * Streams the checklist PDF for a valid signed token. The PDF itself sits in
 * _privacy-quick-checklist.pdf, which Apache refuses to serve directly.
 */
declare(strict_types=1);
define('OPGP_CHECKLIST', true);
require __DIR__ . '/_lib.php';

nl_security_headers();

if (!in_array($_SERVER['REQUEST_METHOD'] ?? '', ['GET', 'HEAD'], true)) {
    header('Allow: GET, HEAD');
    http_response_code(405);
    exit;
}
if (nl_config() === null) {
    cl_redirect('/guide/checklist/link-invalid/?reason=unavailable');
}
if (!cl_download_token_ok((string) ($_GET['t'] ?? ''))) {
    cl_redirect('/guide/checklist/link-invalid/');
}
if (!nl_rate_limit('cl-download', nl_client_ip(), 60, 3600)) {
    http_response_code(429);
    exit;
}
if (!is_file(CL_PDF)) {
    error_log('[checklist] PDF missing on the server');
    http_response_code(500);
    exit;
}

header('Content-Type: application/pdf');
header('Content-Disposition: attachment; filename="' . CL_PDF_NAME . '"');
header('Content-Length: ' . (string) filesize(CL_PDF));
header('Cache-Control: private, no-store');
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
    readfile(CL_PDF);
}
