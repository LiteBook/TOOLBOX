<?php
/**
 * Contact Form Email Handler
 * Secure PHP backend for processing contact form submissions
 */

// Enable error reporting for development (disable in production)
error_reporting(E_ALL);
ini_set('display_errors', 0); // Set to 0 in production

// Set content type to JSON
header('Content-Type: application/json');

// Enable CORS if needed (adjust origin as needed)
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

// Configuration
$config = [
    'recipient_email' => 'your-email@example.com', // CHANGE THIS TO YOUR EMAIL
    'subject_prefix' => '[Contact Form] ',
    'max_message_length' => 5000,
    'rate_limit_file' => 'rate_limit.json' // For basic rate limiting
];

/**
 * Main execution
 */
try {
    // Check request method
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        throw new Exception('Only POST requests are allowed');
    }

    // Basic rate limiting (optional)
    checkRateLimit();

    // Sanitize and validate input
    $input = sanitizeInput($_POST);
    validateInput($input);

    // Check honeypot field for spam protection
    if (!empty($input['website'])) {
        // Silent success response for bots
        sendJsonResponse(true, 'Message sent successfully');
    }

    // Send email
    $emailSent = sendContactEmail($input, $config);

    if ($emailSent) {
        sendJsonResponse(true, 'Message sent successfully');
    } else {
        throw new Exception('Failed to send email');
    }

} catch (Exception $e) {
    // Log error (in production, log to file instead of displaying)
    error_log('Contact form error: ' . $e->getMessage());
    sendJsonResponse(false, $e->getMessage());
}

/**
 * Sanitize input data
 */
function sanitizeInput($data) {
    $sanitized = [];
    
    // Sanitize name
    $sanitized['name'] = isset($data['name']) ? 
        trim(filter_var($data['name'], FILTER_SANITIZE_STRING, FILTER_FLAG_NO_ENCODE_QUOTES)) : '';
    
    // Sanitize email
    $sanitized['email'] = isset($data['email']) ? 
        trim(filter_var($data['email'], FILTER_SANITIZE_EMAIL)) : '';
    
    // Sanitize subject
    $sanitized['subject'] = isset($data['subject']) ? 
        trim(filter_var($data['subject'], FILTER_SANITIZE_STRING, FILTER_FLAG_NO_ENCODE_QUOTES)) : '';
    
    // Sanitize message
    $sanitized['message'] = isset($data['message']) ? 
        trim(filter_var($data['message'], FILTER_SANITIZE_STRING, FILTER_FLAG_NO_ENCODE_QUOTES)) : '';
    
    // Honeypot field
    $sanitized['website'] = isset($data['website']) ? 
        trim(filter_var($data['website'], FILTER_SANITIZE_STRING)) : '';
    
    return $sanitized;
}

/**
 * Validate input data
 */
function validateInput($input) {
    global $config;
    
    // Check required fields
    if (empty($input['name'])) {
        throw new Exception('Name is required');
    }
    
    if (empty($input['email'])) {
        throw new Exception('Email is required');
    }
    
    if (empty($input['subject'])) {
        throw new Exception('Subject is required');
    }
    
    if (empty($input['message'])) {
        throw new Exception('Message is required');
    }
    
    // Validate email format
    if (!filter_var($input['email'], FILTER_VALIDATE_EMAIL)) {
        throw new Exception('Invalid email format');
    }
    
    // Check field lengths
    if (strlen($input['name']) > 100) {
        throw new Exception('Name is too long (max 100 characters)');
    }
    
    if (strlen($input['email']) > 255) {
        throw new Exception('Email is too long (max 255 characters)');
    }
    
    if (strlen($input['subject']) > 200) {
        throw new Exception('Subject is too long (max 200 characters)');
    }
    
    if (strlen($input['message']) > $config['max_message_length']) {
        throw new Exception('Message is too long (max ' . $config['max_message_length'] . ' characters)');
    }
    
    // Check for suspicious patterns
    $suspicious_patterns = [
        '/\[url\s*=/',
        '/\[link\s*=/',
        '/<script/i',
        '/javascript:/i',
        '/bcc:/i',
        '/cc:/i',
        '/content-type:/i',
        '/mime-version:/i'
    ];
    
    foreach ($suspicious_patterns as $pattern) {
        if (preg_match($pattern, $input['message']) || 
            preg_match($pattern, $input['subject']) || 
            preg_match($pattern, $input['name'])) {
            throw new Exception('Message contains suspicious content');
        }
    }
}

/**
 * Send contact email
 */
function sendContactEmail($input, $config) {
    $to = $config['recipient_email'];
    $subject = $config['subject_prefix'] . $input['subject'];
    
    // Construct email body
    $body = "New contact form submission:\n\n";
    $body .= "Name: " . $input['name'] . "\n";
    $body .= "Email: " . $input['email'] . "\n";
    $body .= "Subject: " . $input['subject'] . "\n\n";
    $body .= "Message:\n" . $input['message'] . "\n\n";
    $body .= "---\n";
    $body .= "Sent from: " . $_SERVER['HTTP_HOST'] . "\n";
    $body .= "IP Address: " . getUserIP() . "\n";
    $body .= "User Agent: " . ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown') . "\n";
    $body .= "Timestamp: " . date('Y-m-d H:i:s T') . "\n";
    
    // Set email headers
    $headers = [
        'From' => $config['recipient_email'], // Use your domain email
        'Reply-To' => $input['email'],
        'Return-Path' => $config['recipient_email'],
        'X-Mailer' => 'PHP/' . phpversion(),
        'MIME-Version' => '1.0',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
        // Security headers
        'X-Priority' => '3',
        'X-MSMail-Priority' => 'Normal'
    ];
    
    // Convert headers array to string
    $headerString = '';
    foreach ($headers as $key => $value) {
        $headerString .= $key . ': ' . $value . "\r\n";
    }
    
    // Send email
    return mail($to, $subject, $body, $headerString);
}

/**
 * Get user IP address (handles proxies)
 */
function getUserIP() {
    $ipKeys = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED', 
               'HTTP_X_CLUSTER_CLIENT_IP', 'HTTP_FORWARDED_FOR', 'HTTP_FORWARDED', 'REMOTE_ADDR'];
    
    foreach ($ipKeys as $key) {
        if (array_key_exists($key, $_SERVER)) {
            $ip = explode(',', $_SERVER[$key])[0];
            $ip = trim($ip);
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                return $ip;
            }
        }
    }
    
    return $_SERVER['REMOTE_ADDR'] ?? 'Unknown';
}

/**
 * Basic rate limiting
 */
function checkRateLimit() {
    global $config;
    
    $rateLimitFile = $config['rate_limit_file'];
    $maxAttempts = 5; // Max attempts per IP
    $timeWindow = 3600; // 1 hour in seconds
    $currentTime = time();
    $userIP = getUserIP();
    
    // Load existing rate limit data
    $rateLimits = [];
    if (file_exists($rateLimitFile)) {
        $rateLimits = json_decode(file_get_contents($rateLimitFile), true) ?: [];
    }
    
    // Clean old entries
    $rateLimits = array_filter($rateLimits, function($data) use ($currentTime, $timeWindow) {
        return ($currentTime - $data['first_attempt']) < $timeWindow;
    });
    
    // Check current IP
    if (isset($rateLimits[$userIP])) {
        $attempts = $rateLimits[$userIP];
        if ($attempts['count'] >= $maxAttempts) {
            throw new Exception('Too many requests. Please try again later.');
        }
        $rateLimits[$userIP]['count']++;
    } else {
        $rateLimits[$userIP] = [
            'count' => 1,
            'first_attempt' => $currentTime
        ];
    }
    
    // Save rate limit data
    file_put_contents($rateLimitFile, json_encode($rateLimits), LOCK_EX);
}

/**
 * Send JSON response
 */
function sendJsonResponse($success, $message) {
    $response = [
        'success' => $success,
        'message' => $message,
        'timestamp' => date('c')
    ];
    
    echo json_encode($response);
    exit;
}

/**
 * Additional security functions
 */

// Function to validate CSRF token (if you want to add CSRF protection)
function validateCSRFToken($token) {
    // Start session if not already started
    if (session_status() == PHP_SESSION_NONE) {
        session_start();
    }
    
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

// Function to generate CSRF token
function generateCSRFToken() {
    if (session_status() == PHP_SESSION_NONE) {
        session_start();
    }
    
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    
    return $_SESSION['csrf_token'];
}

// Clean up temporary files (optional cleanup function)
function cleanupOldRateLimitData() {
    global $config;
    
    $rateLimitFile = $config['rate_limit_file'];
    
    if (file_exists($rateLimitFile)) {
        $data = json_decode(file_get_contents($rateLimitFile), true);
        $currentTime = time();
        $timeWindow = 3600;
        
        // Remove entries older than 1 hour
        $cleanData = array_filter($data, function($entry) use ($currentTime, $timeWindow) {
            return ($currentTime - $entry['first_attempt']) < $timeWindow;
        });
        
        if (count($cleanData) !== count($data)) {
            file_put_contents($rateLimitFile, json_encode($cleanData), LOCK_EX);
        }
    }
}

// Optional: Call cleanup function randomly (1% chance)
if (mt_rand(1, 100) === 1) {
    cleanupOldRateLimitData();
}

?>