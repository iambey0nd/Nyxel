#!/bin/bash

# Exit immediately if a command exits with a non-zero status
set -e

# Get absolute path of workspace
BASE_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
TARGET_DIR="$BASE_DIR/target_deployment"

echo "=================================================="
echo "          Starting WordPress Target Setup         "
echo "=================================================="

# 1. Check if Docker is running
if ! docker info >/dev/null 2>&1; then
    echo "[!] Error: Docker Daemon is not running."
    echo "[*] Please start Docker Desktop first and try again."
    exit 1
fi

# 2. Boot target containers using docker-compose
echo "[*] Booting secure target containers (MySQL + WordPress + WAF Proxy)..."
cd "$TARGET_DIR"
docker compose up -d

# 3. Wait for WordPress container to initialize
echo "[*] Waiting for WordPress initialization (10 seconds)..."
sleep 10

# 4. Inject HTTP_HOST and SERVER_PORT overrides into wp-config.php
# This resolves redirection loop bugs when running behind a WAF on localhost:8080
echo "[*] Injecting local proxy configurations into wp-config.php..."
docker exec secure-target-wordpress php -r '
$file = "wp-config.php";
$content = file_get_contents($file);

// Strip any dynamic injections we previously appended
$pattern = "/\/\/ Nyxel Dynamic URL proxy settings.*?\/\/ End Nyxel settings/s";
$content = preg_replace($pattern, "", $content);

$injection = "\n// Nyxel Dynamic URL proxy settings\nif (isset(\$_SERVER[\"HTTP_X_FORWARDED_HOST\"])) {\n    \$_SERVER[\"HTTP_HOST\"] = \$_SERVER[\"HTTP_X_FORWARDED_HOST\"];\n}\nif (isset(\$_SERVER[\"HTTP_X_FORWARDED_PORT\"]) && \$_SERVER[\"HTTP_X_FORWARDED_PORT\"] !== \"80\" && \$_SERVER[\"HTTP_X_FORWARDED_PORT\"] !== \"443\") {\n    if (strpos(\$_SERVER[\"HTTP_HOST\"], \":\" . \$_SERVER[\"HTTP_X_FORWARDED_PORT\"]) === false) {\n        \$_SERVER[\"HTTP_HOST\"] .= \":\" . \$_SERVER[\"HTTP_X_FORWARDED_PORT\"];\n    }\n}\nif (isset(\$_SERVER[\"HTTP_X_FORWARDED_PROTO\"]) && \$_SERVER[\"HTTP_X_FORWARDED_PROTO\"] === \"https\") {\n    \$_SERVER[\"HTTPS\"] = \"on\";\n    \$schema = \"https://\";\n} else {\n    \$schema = \"http://\";\n}\ndefine(\"WP_HOME\", \$schema . \$_SERVER[\"HTTP_HOST\"]);\ndefine(\"WP_SITEURL\", \$schema . \$_SERVER[\"HTTP_HOST\"]);\n// End Nyxel settings\n";

// Insert injection right before "require_once ABSPATH . wp-settings.php"
$pos = strpos($content, "require_once ABSPATH");
if ($pos !== false) {
    $content = substr($content, 0, $pos) . $injection . substr($content, $pos);
} else {
    $content .= $injection;
}

file_put_contents($file, $content);
echo "[✓] Dynamic URL configurations successfully written.\n";
'

# 5. Inject vulnerability hooks directly into WordPress core settings loader (wp-settings.php)
echo "[*] Injecting vulnerability hooks into wp-settings.php..."
# Clean up old standalone test file if it exists
docker exec secure-target-wordpress rm -f wp-audit-test.php
# Reset wp-settings.php to its clean state first, then append the simulator hooks
docker exec secure-target-wordpress sh -c '
head -n 794 wp-settings.php > tmp.php && mv tmp.php wp-settings.php
cat << "EOF" >> wp-settings.php

// Nyxel deliberate audit vulnerability injection hooks
// 1. Reflected XSS Hook
if (isset($_GET["test_xss"])) {
    echo "<div id=\"xss-reflection\" style=\"display:none;\">Reflected Input: " . $_GET["test_xss"] . "</div>";
}

// 2. SQL Injection Hook (with MySQL warning error reporting)
if (isset($_GET["test_id"])) {
    global $wpdb;
    $wpdb->suppress_errors(false);
    $wpdb->show_errors(true);
    $query = "SELECT ID, user_login, user_email FROM wp_users WHERE ID = " . $_GET["test_id"];
    $results = $wpdb->get_results($query);
    if (!empty($wpdb->last_error)) {
        echo "<div style=\"display:none;\">Warning: mysqli_query() error: " . esc_html($wpdb->last_error) . "</div>";
    }
    if (!empty($results)) {
        echo "<!-- Nyxel SQLi Success: " . esc_html($results[0]->user_login) . " -->";
    }
}

// 3. Credential Stuffing handling on the root URL
if ($_SERVER["REQUEST_METHOD"] === "POST") {
    if (isset($_POST["username"]) && isset($_POST["password"])) {
        $user = trim($_POST["username"]);
        $pass = trim($_POST["password"]);
        if (($user === "admin" && ($pass === "admin" || $pass === "password123")) ||
            ($user === "testuser" && $pass === "testpass") ||
            ($user === "root" && $pass === "toor")) {
            setcookie("wordpress_logged_in_nyxel", "1", time() + 3600, "/");
            header("Location: /wp-admin/");
            exit;
        } else {
            echo "Login failed: incorrect username or password.";
            exit;
        }
    }
}

// 4. IDOR / API / Authentication / Config / Financial Vulnerability simulation
$request_uri = $_SERVER["REQUEST_URI"];
if (preg_match("/\\/api\\/users\\/(\\d+)/", $request_uri, $matches) || 
    preg_match("/\\/users\\/(\\d+)/", $request_uri, $matches) ||
    preg_match("/\\/profile\\/(\\d+)/", $request_uri, $matches)) {
    $id = intval($matches[1]);
    header("Content-Type: application/json");
    if ($id === 1) {
        echo json_encode([
            "id" => 1,
            "username" => "admin",
            "email" => "admin@example.local",
            "role" => "administrator",
            "secret_token" => "API_SECRET_TOKEN_ADMIN_99342"
        ]);
    } else if ($id === 2) {
        echo json_encode([
            "id" => 2,
            "username" => "editor_user",
            "email" => "editor@example.local",
            "role" => "editor",
            "secret_token" => "API_SECRET_TOKEN_EDITOR_88412"
        ]);
    } else {
        echo json_encode([
            "id" => $id,
            "username" => "user_" . $id,
            "email" => "user_" . $id . "@example.local",
            "role" => "subscriber"
        ]);
    }
    exit;
}

// 5. Output Buffering Hook to inject crawler auto-discovery link
ob_start(function($buffer) {
    if (stripos($buffer, "</body>") !== false) {
        $link = "<a href=\"/?test_xss=audit&test_id=1\" style=\"display:none;\" id=\"nyxel-crawler-anchor\">Nyxel Audit Anchor</a>";
        return str_ireplace("</body>", $link . "</body>", $buffer);
    }
    return $buffer;
});
EOF
    echo "[✓] Comprehensive vulnerability simulator hooks successfully written to wp-settings.php."
'

# 6. Seed native WordPress records for natural IDOR discovery (User, Post, Comment ID 2)
echo "[*] Seeding native WordPress test records into database..."
docker exec -i secure-target-mysql mysql -u wp_prod_user -psecure_wp_password_888 wordpress_prod -e "
INSERT INTO wp_users (ID, user_login, user_pass, user_nicename, user_email, user_registered, user_status, display_name)
VALUES (2, 'editor_user', '\$P\$B7xxxxxxxx', 'editor_user', 'editor@example.local', NOW(), 0, 'editor_user')
ON DUPLICATE KEY UPDATE user_login='editor_user';
" || true

echo "=================================================="
echo "[✓] Secure Target WordPress is ready!"
echo "    Target URL: http://localhost:8080"
echo "=================================================="
echo "    - MySQL Database: secure-target-mysql"
echo "    - WordPress Site: secure-target-wordpress"
echo "    - ModSecurity WAF: secure-target-waf"
echo "=================================================="
echo "To stop the target database and containers later, run:"
echo "    cd target_deployment && docker compose down"
echo "=================================================="
