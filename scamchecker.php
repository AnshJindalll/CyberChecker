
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
    input[type="text"],
    input[type="email"],
    textarea {
      width: 100%;
      padding: 10px;
      border: 1px solid #ccc;
      border-radius: 6px;
      margin-top: 8px;
      font-size: 16px;
      resize: none;
    }
    textarea {
    height: 120px;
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
    .result {
    margin-top: 25px;
    padding: 15px;
    border-radius: 6px;
    background: #f0f8ff;
    border: 1px solid #cce5ff;
    color: #004085;
    display: none;
    }
  </style>
</head>
<body>


<?php
$GSB_KEY = 'AIzaSyD15RtY6vomavkWPp3dPz8xFQ_WhywJgG0'; 

function checkUrlWithSafeBrowsing($url, $apiKey) {
    if (empty($apiKey)) {
        return ['available' => false, 'error' => 'API key is missing.'];
    }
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
            "threatEntries" => [
                ["url" => $url]
            ]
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
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if ($response === false) {
        return ['available' => true, 'error' => "cURL error: {$curlError}", 'http' => $httpCode];
    }
    $data = json_decode($response, true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        return ['available' => true, 'error' => 'Invalid JSON response from Safe Browsing API', 'raw' => $response, 'http' => $httpCode];
    }
    $isMalicious = !empty($data['matches']);
    return ['available' => true, 'malicious' => $isMalicious, 'raw' => $data, 'http' => $httpCode];
}

function fetchHeadersAndCookies($url) {
    $ch = curl_init($url);
    $bytes_received = 0;
    $max_bytes = 1024 * 100; 

    curl_setopt_array($ch, [
        CURLOPT_HEADER => true,
        CURLOPT_NOBODY => false,         
        CURLOPT_RETURNTRANSFER => false, 
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 10,
        CURLOPT_TIMEOUT => 10,
        CURLOPT_USERAGENT => 'Simple-Scam-Checker/1.0',
    ]);

    $headers_buffer = '';
    curl_setopt($ch, CURLOPT_HEADERFUNCTION, function($ch, $header_line) use (&$headers_buffer) {
        $headers_buffer .= $header_line;
        return strlen($header_line);
    });

    curl_setopt($ch, CURLOPT_WRITEFUNCTION, function($ch, $data) use (&$bytes_received, $max_bytes) {
        $len = strlen($data);
        $bytes_received += $len;
        if ($bytes_received > $max_bytes) {
            return 0; 
        }
        return $len;
    });

    $exec = curl_exec($ch);
    $curlErr = curl_error($ch);
    $info = curl_getinfo($ch);
    curl_close($ch);

    if ($exec === false && !$headers_buffer) {
        return ['error' => $curlErr ?: 'Unknown error'];
    }

    return ['headers_raw' => $headers_buffer, 'cookies' => $cookies, 'info' => $info, 'curl_error' => $curlErr];
}

// --- Main ---
echo '<div class="container">';
echo '<h1>🫆 Scam Checker</h1>';
echo '<form method="POST" style="font-family:Segoe UI,Roboto,Arial;margin:20px; text-align:center;">';
echo '<input name="url" placeholder="https://example.com" value="' . htmlspecialchars($_POST['url'] ?? '') . '" style="width:380px;padding:8px;margin-right:8px">';
echo '<button type="submit" style="padding:8px 12px">Check</button>';
echo '</form>';
echo '<p style="color:gray;font-size:13px;text-align:center;">Tip: test with <code>http://testsafebrowsing.appspot.com/s/malware.html</code> to force a match.</p>';
echo '</div>';

// Result section (only shown when user submits URL)
if (isset($_POST['url'])) {
    $targetUrl = trim($_POST['url']);
    echo '<div class="container" style="margin-top:40px;">';
    echo '<h2>🔍 Scan Results</h2>';
    echo "<p>Checking: <b>" . htmlspecialchars($targetUrl) . "</b></p>";

    if (!filter_var($targetUrl, FILTER_VALIDATE_URL)) {
        echo "<p style='color:crimson;'>❌ Invalid URL format provided.</p>";
    } else {
        // Google Safe Browsing
        $gRes = checkUrlWithSafeBrowsing($targetUrl, $GSB_KEY);
        if ($gRes['available'] === false) {
            echo "<p style='color:orange'>Google Safe Browsing: <b>not available</b> — missing API key.</p>";
        } elseif (!empty($gRes['error'])) {
            echo "<p style='color:orange'>Google Safe Browsing error: " . htmlspecialchars($gRes['error']) . "</p>";
        } else {
            if (!empty($gRes['malicious'])) {
                echo "<p style='color:red;font-weight:bold'>🚨 Threat detected — potentially malicious</p>";
            } else {
                echo "<p style='color:green;font-weight:bold'>✅ No known threats detected for this URL.</p>";
            }
        }

        // Local keyword check
        $suspiciousWords = ['login','verify','confirm','bank','secure','update','account','password','free','prize','win'];
        $isSuspiciousLocal = false;
        foreach ($suspiciousWords as $w) {
            if (stripos($targetUrl, $w) !== false) { $isSuspiciousLocal = true; break; }
        }
        if ($isSuspiciousLocal) {
            echo "<p style='color:darkorange'>⚠️ Suspicious keyword(s) found in URL.</p>";
        }

        // Cookie check
        echo "<h3>🍪 Cookie & Header Check</h3>";
        $hc = fetchHeadersAndCookies($targetUrl);
        if (!empty($hc['error'])) {
            echo "<p style='color:orange'>Could not fetch headers: " . htmlspecialchars($hc['error']) . "</p>";
        } else {
            if (!empty($hc['cookies'])) {
                echo "<p>Cookies set by site:</p><ul>";
                $counter = 0;
                foreach ($hc['cookies'] as $c) {
                    $flag = (preg_match('/(session|sid|token|auth|jwt|track)/i', $c) ? " <small style='color:#b02a2a'>(tracking/session)</small>" : "");
                    echo "<li><small style='font-size:13px;color:#444;'>" . htmlspecialchars($c) . $flag . "</small></li>";
                    $counter++;
                }
                echo "</ul>";
                echo "Total cookies found: " . $counter;
            } else {
                echo "<p>No Set-Cookie headers found.</p>";
            }
        }
    }
    
}

//Google's Safe Browsing check
$gRes = checkUrlWithSafeBrowsing($targetUrl, $GSB_KEY);
if ($gRes['available'] === false) {
    echo "<p style='color:orange'>Google Safe Browsing: <b>not available</b> — missing API key.</p>";
} elseif (!empty($gRes['error'])) {
    echo "<p style='color:orange'>Google Safe Browsing error: " . htmlspecialchars($gRes['error']) . " (HTTP: " . htmlspecialchars($gRes['http'] ?? '') . ")</p>";
    if (!empty($gRes['raw'])) {
        echo "<details><summary>Raw response</summary><pre style='white-space:pre-wrap;'>" . htmlspecialchars(print_r($gRes['raw'], true)) . "</pre></details>";
    }
} else {
    if (!empty($gRes['malicious'])) {
        echo "<p style='color:red;font-weight:bold'>🚨 Google Safe Browsing: <b>Threat detected — potentially malicious</b></p>";
    } else {
        echo "<p style='color:green'>✅ Google Safe Browsing: <b>No known threats detected for this URL.</b></p>";
    }}

//Local keywords
$suspiciousWords = ['login','verify','confirm','bank','secure','update','account','password','free','prize','win'];
$isSuspiciousLocal = false;
foreach ($suspiciousWords as $w) {
    if (stripos($targetUrl, $w) !== false) { $isSuspiciousLocal = true; break; }
}
if ($isSuspiciousLocal) {
    echo "<p style='color:darkorange'>⚠️ WARNING! suspicious keyword(s) found in URL</p>";
}

//Cookies
echo "<h3>🍪 Cookie & Header Check</h3>";
$hc = fetchHeadersAndCookies($targetUrl);
if (!empty($hc['error'])) {
    echo "<p style='color:orange'>Could not fetch headers: " . htmlspecialchars($hc['error']) . "</p>";
} else {
    if (!empty($hc['cookies'])) {
        echo "<p>Cookies set by site:</p><ul>";
        $counter = 0;
        foreach ($hc['cookies'] as $c) {
            $flag = (preg_match('/(session|sid|token|auth|jwt|track)/i', $c) ? " <small style='color:#b02a2a'>(looks like session/tracking)</small>" : "");
            echo "<li><small style='font-size:13px;color:#444;'>" . htmlspecialchars($c) . $flag . "</small></li>";
            $counter++;
        }   
        echo "</ul>";
        echo "Total no. of cookies used by the site are: ".$counter;
    } else {
        echo "<p>No Set-Cookie headers found.</p>";
    }
}

echo "<hr style='margin-top:18px'></div>";
showForm($targetUrl);
?>
