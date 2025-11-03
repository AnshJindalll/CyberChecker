<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Scam Checker</title>
  <style>
    body {
      font-family: Arial, sans-serif;
      background: url('https://static.vecteezy.com/system/resources/thumbnails/017/856/900/small/digital-padlock-with-hud-virtual-screen-on-blue-background-cyber-security-technology-and-privacy-data-network-protection-concept-vector.jpg');
      background-size: cover;
      margin: 0;
      padding: 0;
    }
    .container {
      max-width: 600px;
      background: #fff;
      margin: 80px auto;
      padding: 30px 40px;
      border-radius: 10px;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
    }
    h1 {
      text-align: center;
      color: #333;
      margin-bottom: 25px;
    }
    label {
      font-weight: bold;
      display: block;
      margin-top: 15px;
      color: #555;
    }
    input[type="text"] {
      width: 100%;
      padding: 10px;
      border: 1px solid #ccc;
      border-radius: 6px;
      margin-top: 8px;
      font-size: 16px;
    }
    button {
      display: block;
      width: 100%;
      background: #007BFF;
      color: white;
      font-size: 16px;
      font-weight: bold;
      border: none;
      border-radius: 6px;
      padding: 12px;
      margin-top: 20px;
      cursor: pointer;
      transition: background 0.3s ease;
    }
    button:hover {
      background: #0056b3;
    }
    h3 {
      margin-top: 20px;
      color: #333;
    }
  </style>
</head>
<body>

<?php
$GSB_KEY = 'AIzaSyD15RtY6vomavkWPp3dPz8xFQ_WhywJgG0'; // Replace with your valid key

function checkUrlWithSafeBrowsing($url, $apiKey) {
    $apiUrl = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" . urlencode($apiKey);
    $requestBody = json_encode([
        "client" => [
            "clientId" => "my-php-app",
            "clientVersion" => "1.0.0"
        ],
        "threatInfo" => [
            "threatTypes" => ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes" => ["ANY_PLATFORM"],
            "threatEntryTypes" => ["URL"],
            "threatEntries" => [["url" => $url]]
        ]
    ]);

    $ch = curl_init($apiUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_POSTFIELDS => $requestBody,
        CURLOPT_TIMEOUT => 10,
        CURLOPT_SSL_VERIFYPEER => true,
    ]);
    $response = curl_exec($ch);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($response === false) {
        return ['error' => "cURL error: {$curlError}"];
    }

    $data = json_decode($response, true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        return ['error' => 'Invalid JSON response from Safe Browsing API'];
    }

    $isMalicious = !empty($data['matches']);
    return ['malicious' => $isMalicious, 'raw' => $data];
}

function fetchHeadersAndCookies($url) {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_HEADER => true,
        CURLOPT_NOBODY => false,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 10,
        CURLOPT_TIMEOUT => 10,
        CURLOPT_USERAGENT => 'Simple-Scam-Checker/1.0',
    ]);

    $response = curl_exec($ch);
    $curlErr = curl_error($ch);
    $info = curl_getinfo($ch);
    curl_close($ch);

    if ($response === false) {
        return ['error' => $curlErr ?: 'Unknown error'];
    }

    $header_size = $info['header_size'] ?? 0;
    $header_part = substr($response, 0, $header_size);

    preg_match_all('/^Set-Cookie:\s*([^;]*)/mi', $header_part, $matches);
    $cookies = $matches[1] ?? [];

    return [
        'headers_raw' => $header_part,
        'cookies' => $cookies,
        'info' => $info,
        'curl_error' => $curlErr
    ];
}

// ---- MAIN ----
echo '<div class="container">';
echo '<h1>🫆 Scam Checker</h1>';
echo '<form method="POST">';
echo '<input name="url" placeholder="https://example.com" value="' . htmlspecialchars($_POST['url'] ?? '') . '">';
echo '<button type="submit">Check</button>';
echo '</form>';
echo '<p style="color:gray;font-size:13px;text-align:center;">Tip: try <code>http://testsafebrowsing.appspot.com/s/malware.html</code></p>';
echo '</div>';

// --- Handle Submission ---
if (!empty($_POST['url'])) {
    $targetUrl = trim($_POST['url']);
    echo '<div class="container" style="margin-top:40px;">';
    echo '<h2>🔍 Scan Results</h2>';
    echo "<p>Checking: <b>" . htmlspecialchars($targetUrl) . "</b></p>";

    if (!filter_var($targetUrl, FILTER_VALIDATE_URL)) {
        echo "<p style='color:crimson;'>❌ Invalid URL format.</p></div>";
        exit;
    }

    // --- Google Safe Browsing ---
    $gRes = checkUrlWithSafeBrowsing($targetUrl, $GSB_KEY);
    if (!empty($gRes['error'])) {
        echo "<p style='color:orange'>Google Safe Browsing error: " . htmlspecialchars($gRes['error']) . "</p>";
    } else {
        if (!empty($gRes['malicious'])) {
            echo "<p style='color:red;font-weight:bold'>🚨 Google Safe Browsing: Threat detected — potentially malicious</p>";
        } else {
            echo "<p style='color:green;font-weight:bold'>✅ Google Safe Browsing: No known threats detected</p>";
        }
    }

    // --- Local Keyword Check ---
    $suspiciousWords = ['login','verify','confirm','bank','secure','update','account','password','free','prize','win'];
    $isSuspiciousLocal = false;
    foreach ($suspiciousWords as $w) {
        if (stripos($targetUrl, $w) !== false) {
            $isSuspiciousLocal = true; break;
        }
    }
    if ($isSuspiciousLocal) {
        echo "<p style='color:darkorange'>⚠️ Suspicious keyword(s) found in URL.</p>";
    }

    // --- Header & Cookie Check ---
    echo "<h3>🍪 Cookie & Header Check</h3>";
    $hc = fetchHeadersAndCookies($targetUrl);
    if (!empty($hc['error'])) {
        echo "<p style='color:orange'>Could not fetch headers: " . htmlspecialchars($hc['error']) . "</p>";
    } else {
        if (!empty($hc['cookies'])) {
            echo "<ul>";
            $counter = 0;
            foreach ($hc['cookies'] as $c) {
                $flag = (preg_match('/(session|sid|token|auth|jwt|track)/i', $c) ? " <small style='color:#b02a2a'>(session/tracking)</small>" : "");
                echo "<li><small style='font-size:13px;color:#444;'>" . htmlspecialchars($c) . $flag . "</small></li>";
                $counter++;
            }
            echo "</ul>";
            echo "<p>Total cookies found: <b>$counter</b></p>";
        } else {
            echo "<p>No Set-Cookie headers found.</p>";
        }
    }

    echo "</div>";
}
?>
</body>
</html>
