<?php
/**
 * onlinePGP free checklist: shared helpers.
 *
 * Flow (double opt-in, no database):
 *   1. subscribe.php  : validates the form and sends a "confirm" email.
 *   2. confirm.php    : verifies the signed link, stores the contact in the Resend
 *                       segment "onlinePGP Checklist", sends the delivery email
 *                       and redirects to /guide/checklist/ready/.
 *   3. download.php   : serves the PDF for a signed token (the file lives in
 *                       _privacy-quick-checklist.pdf, which Apache denies directly).
 *   4. unsubscribe.php: removes the contact from the segment.
 *
 * It reuses the Security Watch plumbing (Resend client, rate limits, config file
 * outside the web root with the Resend key and the HMAC secret). Every signature
 * here uses its own purpose prefix, so a Security Watch link can never be replayed
 * against this flow and the other way round.
 */
declare(strict_types=1);

if (!defined('OPGP_CHECKLIST')) {
    http_response_code(404);
    exit;
}
define('OPGP_NEWSLETTER', true); // lets the shared helpers load
require __DIR__ . '/../newsletter/_lib.php';

const CL_SEGMENT_ID = '0a3a9ada-cb12-4be5-b331-01464bb8c762'; // Resend segment "onlinePGP Checklist"
const CL_FROM = 'OnlinePGP <contact@onlinepgp.com>';
const CL_PDF = __DIR__ . '/_privacy-quick-checklist.pdf';
const CL_PDF_NAME = 'onlinePGP-privacy-quick-checklist.pdf';
const CL_DL_TTL_EMAIL = 31536000; // the link in the delivery email works for a year
const CL_DL_TTL_PAGE = 3600;      // the button on the "ready" page works for an hour

function cl_sign(string $purpose, string $data): string
{
    $cfg = nl_config();
    return nl_b64url_encode(hash_hmac('sha256', $purpose . '|' . $data, $cfg['hmac_secret'], true));
}

function cl_confirm_url(string $email): string
{
    $expires = time() + NL_TOKEN_TTL;
    return NL_SITE . '/api/checklist/confirm.php?e=' . nl_b64url_encode($email)
        . '&x=' . $expires . '&s=' . cl_sign('cl-confirm', $email . '|' . $expires);
}

/** Opaque download token: "<expiry>.<signature>". It carries no email address. */
function cl_download_token(int $ttl): string
{
    $expires = time() + $ttl;
    return $expires . '.' . cl_sign('cl-dl', (string) $expires);
}

function cl_download_token_ok(string $token): bool
{
    if (!preg_match('/^(\d{9,11})\.([A-Za-z0-9_-]{20,64})$/', $token, $m)) {
        return false;
    }
    return (int) $m[1] >= time() && hash_equals(cl_sign('cl-dl', $m[1]), $m[2]);
}

function cl_download_url(int $ttl): string
{
    return NL_SITE . '/api/checklist/download.php?t=' . cl_download_token($ttl);
}

function cl_unsub_sig(string $email): string
{
    return cl_sign('cl-unsub', $email);
}

function cl_unsub_url(string $email): string
{
    return NL_SITE . '/api/checklist/unsubscribe.php?e=' . nl_b64url_encode($email) . '&s=' . cl_unsub_sig($email);
}

/** True when the client asked for JSON (the fetch enhancement), false for a plain form post. */
function cl_wants_json(): bool
{
    return stripos($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json') !== false;
}

function cl_redirect(string $path): void
{
    nl_redirect($path);
}

/**
 * Shared dark email layout, same look as the Security Watch emails.
 * $body is trusted HTML built in this file. $footer is the "why you got this" block.
 */
function cl_email_html(string $title, string $preheader, string $body, string $footer): string
{
    return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="color-scheme" content="dark">
<meta name="supported-color-schemes" content="dark">
<title>{$title}</title>
</head>
<body style="margin:0;padding:0;background-color:#0b1118;color:#f1f5f9;font-family:Inter,'Segoe UI',Roboto,Arial,Helvetica,sans-serif;">
<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;font-size:1px;line-height:1px;color:#0b1118;">{$preheader}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0b1118" style="background-color:#0b1118;">
<tr><td align="center" style="padding-top:28px;padding-right:12px;padding-bottom:32px;padding-left:12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:600px;">
<tr><td style="padding-top:0;padding-right:4px;padding-bottom:18px;padding-left:4px;">
<a href="https://onlinepgp.com/" style="text-decoration:none;color:#f1f5f9;"><img src="https://onlinepgp.com/static/email/logo.png" width="34" height="34" alt="OnlinePGP" border="0" style="display:inline-block;vertical-align:middle;border-radius:8px;border:0;"><span style="vertical-align:middle;margin-left:10px;font-size:17px;font-weight:700;color:#f1f5f9;">OnlinePGP</span></a>
</td></tr>
<tr><td bgcolor="#111a24" style="background-color:#111a24;border:1px solid #223040;border-radius:16px;padding-top:28px;padding-right:26px;padding-bottom:28px;padding-left:26px;">
<div style="height:4px;width:64px;line-height:4px;font-size:4px;background-color:#10b981;background-image:linear-gradient(135deg,#10b981 0%,#34d399 100%);border-radius:4px;">&nbsp;</div>
{$body}
</td></tr>
<tr><td align="center" style="padding-top:22px;padding-right:8px;padding-bottom:0;padding-left:8px;">
<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:12px;line-height:19px;color:#64748b;">{$footer}</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>
HTML;
}

function cl_button(string $url, string $label): string
{
    $u = htmlspecialchars($url, ENT_QUOTES, 'UTF-8');
    return '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin-top:8px;margin-bottom:22px;"><tr><td align="center" bgcolor="#10b981" style="background-color:#10b981;background-image:linear-gradient(135deg,#10b981 0%,#34d399 100%);border-radius:12px;">'
        . '<a href="' . $u . '" style="display:inline-block;padding-top:13px;padding-right:26px;padding-bottom:13px;padding-left:26px;font-size:15px;line-height:20px;font-weight:700;color:#04130d;text-decoration:none;">'
        . htmlspecialchars($label, ENT_QUOTES, 'UTF-8') . '</a></td></tr></table>';
}

const CL_H1 = 'margin-top:22px;margin-right:0;margin-bottom:14px;margin-left:0;font-size:24px;line-height:31px;font-weight:700;color:#f1f5f9;';
const CL_P = 'margin-top:0;margin-right:0;margin-bottom:14px;margin-left:0;font-size:15px;line-height:24px;color:#cbd5e1;';
const CL_SMALL = 'margin-top:0;margin-right:0;margin-bottom:8px;margin-left:0;font-size:13px;line-height:20px;color:#94a3b8;';
const CL_LINK = 'margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:12px;line-height:18px;color:#64748b;word-break:break-all;';
const CL_BOX = 'background-color:#0d151e;border:1px solid #223040;border-radius:12px;';

/** Email 1: confirm the address. Clicking the button unlocks the checklist. */
function cl_confirmation_email(string $email, string $url): array
{
    $safe = htmlspecialchars($url, ENT_QUOTES, 'UTF-8');
    $body = '<h1 style="' . CL_H1 . '">Confirm your email to get the checklist</h1>'
        . '<p style="' . CL_P . '">Someone (hopefully you) asked for the free <strong style="color:#f1f5f9;">Privacy Quick Checklist</strong> from OnlinePGP.com at this address. Click the button and we will send you the PDF right away.</p>'
        . cl_button($url, 'Confirm and get my checklist')
        . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0d151e" style="' . CL_BOX . '"><tr><td style="padding-top:16px;padding-right:18px;padding-bottom:16px;padding-left:18px;">'
        . '<p style="margin-top:0;margin-right:0;margin-bottom:6px;margin-left:0;font-size:12px;line-height:16px;letter-spacing:1px;text-transform:uppercase;font-weight:700;color:#34d399;">What you will get</p>'
        . '<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:14px;line-height:21px;color:#94a3b8;">The one page checklist with 24 high impact privacy actions, then an occasional email about the Traceless privacy guide and practical tips. Every email has a one click unsubscribe link.</p>'
        . '</td></tr></table>'
        . '<p style="margin-top:18px;' . substr(CL_SMALL, strlen('margin-top:0;')) . '">This link expires in 48 hours. If you did not ask for this, ignore this email: nothing is stored and you will not hear from us again.</p>'
        . '<p style="' . CL_LINK . '">Button not working? Copy this link into your browser:<br><a href="' . $safe . '" style="color:#34d399;text-decoration:none;">' . $safe . '</a></p>';
    $footer = 'OnlinePGP &middot; Client-side PGP tools in your browser &middot; <a href="https://onlinepgp.com/privacy/#checklist" style="color:#94a3b8;">Privacy policy</a>';
    $text = "OnlinePGP free Privacy Quick Checklist\n\n"
        . "Someone (hopefully you) asked for the free Privacy Quick Checklist from OnlinePGP.com at this address.\n\n"
        . "Confirm your email and get the PDF:\n{$url}\n\n"
        . "You will also get an occasional email about the Traceless privacy guide and practical tips. Every email has an unsubscribe link.\n\n"
        . "This link expires in 48 hours. If you did not ask for this, ignore this email: nothing is stored and you will not hear from us again.\n\n"
        . "Privacy policy: https://onlinepgp.com/privacy/#checklist\n";
    return [
        'from' => CL_FROM,
        'to' => [$email],
        'reply_to' => NL_REPLY_TO,
        'subject' => 'Confirm your email to get the free Privacy Quick Checklist',
        'html' => cl_email_html('Confirm your email', 'One click and the checklist is yours.', $body, $footer),
        'text' => $text,
        'tags' => [['name' => 'category', 'value' => 'checklist_confirm']],
    ];
}

/** Email 2: the checklist itself (signed link), a soft mention of the guide, unsubscribe. */
function cl_delivery_email(string $email): array
{
    $dl = cl_download_url(CL_DL_TTL_EMAIL);
    $unsub = cl_unsub_url($email);
    $safeDl = htmlspecialchars($dl, ENT_QUOTES, 'UTF-8');
    $safeUnsub = htmlspecialchars($unsub, ENT_QUOTES, 'UTF-8');
    $body = '<h1 style="' . CL_H1 . '">Your Privacy Quick Checklist</h1>'
        . '<p style="' . CL_P . '">Thanks for confirming. Here is your one page checklist: 24 high impact actions for accounts, phone, browsing, photos and files, messages and email, and your online footprint. Beginner and Intermediate actions are marked B and I.</p>'
        . cl_button($dl, 'Download the checklist (PDF)')
        . '<p style="' . CL_P . '"><strong style="color:#f1f5f9;">How to use it:</strong> print it or keep it on your phone, and tick one box a day. In a month you will have closed the gaps attackers use most often. You are welcome to share it, unchanged, with family and friends.</p>'
        . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#0d151e" style="' . CL_BOX . '"><tr><td style="padding-top:16px;padding-right:18px;padding-bottom:16px;padding-left:18px;">'
        . '<p style="margin-top:0;margin-right:0;margin-bottom:6px;margin-left:0;font-size:12px;line-height:16px;letter-spacing:1px;text-transform:uppercase;font-weight:700;color:#34d399;">If you want to go further</p>'
        . '<p style="margin-top:0;margin-right:0;margin-bottom:10px;margin-left:0;font-size:14px;line-height:21px;color:#94a3b8;">The checklist is a slice of <strong style="color:#cbd5e1;">Traceless</strong>, our 88 page illustrated playbook with a 30 day action plan, written by a pentester. No pressure: the free tools on the site stay free.</p>'
        . '<p style="margin-top:0;margin-right:0;margin-bottom:0;margin-left:0;font-size:14px;line-height:21px;"><a href="https://onlinepgp.com/guide/" style="color:#34d399;text-decoration:none;font-weight:700;">See what is inside the guide</a></p>'
        . '</td></tr></table>'
        . '<p style="margin-top:18px;' . substr(CL_LINK, strlen('margin-top:0;')) . '">Button not working? Copy this link into your browser:<br><a href="' . $safeDl . '" style="color:#34d399;text-decoration:none;">' . $safeDl . '</a></p>';
    $footer = 'You get this email because you asked for the checklist on OnlinePGP.com and agreed to receive occasional emails about the guide and privacy tips.<br>'
        . '<a href="' . $safeUnsub . '" style="color:#94a3b8;">Unsubscribe</a> &middot; <a href="https://onlinepgp.com/privacy/#checklist" style="color:#94a3b8;">Privacy policy</a>';
    $text = "Your Privacy Quick Checklist\n\n"
        . "Thanks for confirming. Here is your one page checklist: 24 high impact actions for accounts, phone, browsing, photos and files, messages and email, and your online footprint.\n\n"
        . "Download the PDF:\n{$dl}\n\n"
        . "How to use it: print it or keep it on your phone, and tick one box a day. You are welcome to share it, unchanged, with family and friends.\n\n"
        . "If you want to go further, the checklist is a slice of Traceless, our 88 page illustrated privacy playbook with a 30 day action plan. No pressure, the free tools stay free:\nhttps://onlinepgp.com/guide/\n\n"
        . "You get this email because you asked for the checklist on OnlinePGP.com and agreed to receive occasional emails about the guide and privacy tips.\n"
        . "Unsubscribe: {$unsub}\nPrivacy policy: https://onlinepgp.com/privacy/#checklist\n";
    return [
        'from' => CL_FROM,
        'to' => [$email],
        'reply_to' => NL_REPLY_TO,
        'subject' => 'Your free Privacy Quick Checklist (PDF)',
        'html' => cl_email_html('Your Privacy Quick Checklist', 'Your one page, 24 action privacy checklist is inside.', $body, $footer),
        'text' => $text,
        'headers' => [
            'List-Unsubscribe' => '<' . $unsub . '>',
            'List-Unsubscribe-Post' => 'List-Unsubscribe=One-Click',
        ],
        'tags' => [['name' => 'category', 'value' => 'checklist_delivery']],
    ];
}
