<?php
/**
 * Plugin Name:       SiteShield Security
 * Plugin URI:        https://example.invalid/siteshield
 * Description:       Lightweight general WordPress security: login protection, firewall, hardening, malware & defacement checks, spam/bot defence, vulnerability awareness and plain-language alerts. Working title — test build.
 * Version:           0.2.2
 * Author:            Sahan Madushanka
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       siteshield
 * Requires at least: 6.0
 * Requires PHP:      7.4
 *
 * Performance promise: no CSS/JS is loaded for normal front-end visitors.
 * Heavy work (scans, syncs) runs scheduled/chunked in the background.
 * No plugin alone can promise 100% protection; large DDoS floods need a
 * CDN/host in front of the site.
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

define( 'SITESHIELD_VERSION', '0.2.2' );
define( 'SITESHIELD_FILE', __FILE__ );
define( 'SITESHIELD_DIR', plugin_dir_path( __FILE__ ) );
define( 'SITESHIELD_URL', plugin_dir_url( __FILE__ ) );

require_once SITESHIELD_DIR . 'includes/class-util.php';
require_once SITESHIELD_DIR . 'includes/class-settings.php';
require_once SITESHIELD_DIR . 'includes/class-log.php';
require_once SITESHIELD_DIR . 'includes/class-alerts.php';
require_once SITESHIELD_DIR . 'includes/class-firewall.php';
require_once SITESHIELD_DIR . 'includes/class-login.php';
require_once SITESHIELD_DIR . 'includes/class-hardening.php';
require_once SITESHIELD_DIR . 'includes/class-spam.php';
require_once SITESHIELD_DIR . 'includes/class-scanner.php';
require_once SITESHIELD_DIR . 'includes/class-updates.php';
require_once SITESHIELD_DIR . 'includes/class-checks.php';
require_once SITESHIELD_DIR . 'includes/class-score.php';
require_once SITESHIELD_DIR . 'includes/class-integrity.php';
require_once SITESHIELD_DIR . 'includes/class-audit.php';
require_once SITESHIELD_DIR . 'includes/class-recovery.php';
if ( is_admin() ) {
	require_once SITESHIELD_DIR . 'includes/class-admin.php';
}

register_activation_hook( __FILE__, array( 'SiteShield_Settings', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'SiteShield_Settings', 'deactivate' ) );

add_action( 'plugins_loaded', static function () {
	SiteShield_Firewall::init();
	SiteShield_Login::init();
	SiteShield_Hardening::init();
	SiteShield_Spam::init();
	SiteShield_Scanner::init();
	SiteShield_Updates::init();
	SiteShield_Alerts::init();
	SiteShield_Integrity::init();
	SiteShield_Audit::init();
	SiteShield_Recovery::init();
	if ( is_admin() ) { SiteShield_Admin::init(); }
} );
