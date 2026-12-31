<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * SiteShield dashboard v2: dark command-center, 16-section left sidebar,
 * Dark/Light colour switch at the top, non-sticky top strip, plain
 * verdict first, every count clickable to its exact breakdown.
 * Real site data only — unavailable items say "Not checked yet" /
 * "not connected yet", never fake numbers.
 */
class SiteShield_Admin {
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'admin_init', array( __CLASS__, 'handle_actions' ) );
	}
	public static function menu() {
		$findings = count( SiteShield_Scanner::open_findings() );
		$label = 'SiteShield' . ( $findings ? ' <span class="update-plugins"><span class="plugin-count">' . $findings . '</span></span>' : '' );
		add_menu_page( 'SiteShield', $label, 'manage_options', 'siteshield', array( __CLASS__, 'render' ), SITESHIELD_URL . 'assets/icon-128x128.png', 80 );
	}
	public static function assets( $hook ) {
		if ( 'toplevel_page_siteshield' !== $hook ) { return; } // Admin assets ONLY on our screens.
		wp_enqueue_style( 'siteshield-admin', SITESHIELD_URL . 'assets/admin.css', array(), SITESHIELD_VERSION );
		wp_enqueue_script( 'siteshield-admin', SITESHIELD_URL . 'assets/admin.js', array(), SITESHIELD_VERSION, true );
		add_action( 'admin_head', array( __CLASS__, 'font_preload' ) );
	}

	public static function font_preload() {
		foreach ( array( 'manrope-latin-400-normal', 'manrope-latin-700-normal', 'manrope-latin-800-normal' ) as $f ) {
			echo '<link rel="preload" href="' . esc_url( SITESHIELD_URL . 'assets/fonts/' . $f . '.woff2' ) . '" as="font" type="font/woff2" crossorigin>' . "\n";
		}
	}
	private static function badges() {
		$cached = get_transient( 'ss_badges' );
		if ( is_array( $cached ) ) { return $cached; }
		$b = array(
			'malware' => count( SiteShield_Scanner::open_findings() ),
			'bot' => count( SiteShield_Spam::quarantine() ),
			'vuln' => count( SiteShield_Updates::vulnerabilities() ),
			'integrity' => count( SiteShield_Integrity::changes() ),
			'hardening' => 0, 'incident' => 0,
		);
		$score = SiteShield_Score::compute();
		foreach ( $score['categories'] as $cat ) {
			if ( 'hardening' === $cat['key'] ) { foreach ( $cat['checks'] as $c ) { if ( 'fail' === $c['status'] ) { $b['hardening']++; } } }
		}
		$b['incident'] = $b['malware'] ? 1 : 0;
		set_transient( 'ss_badges', $b, 60 );
		return $b;
	}
	private static function tabs() {
		$b = self::badges();
		$bd = static function ( $k, $cls ) use ( $b ) { return ! empty( $b[ $k ] ) ? array( (string) $b[ $k ], $cls ) : array( '', '' ); };
		list( $m, $mc ) = $bd( 'malware', 'red' ); list( $bot, $botc ) = $bd( 'bot', 'amber' );
		list( $v, $vc ) = $bd( 'vuln', 'red' ); list( $i, $ic ) = $bd( 'integrity', 'amber' );
		list( $h, $hc ) = $bd( 'hardening', 'amber' ); list( $inc, $incc ) = $bd( 'incident', 'red' );
		return array(
			'overview'   => array( 'Overview', '', 'dashicons-dashboard', '' ),
			'malware'    => array( 'Malware Scanner', $m, 'dashicons-search', $mc ),
			'firewall'   => array( 'Firewall', '', 'dashicons-shield-alt', '' ),
			'login'      => array( 'Login Security', '', 'dashicons-lock', '' ),
			'bot'        => array( 'Bot Protection', $bot, 'dashicons-admin-users', $botc ),
			'vuln'       => array( 'Vulnerability Scanner', $v, 'dashicons-warning', $vc ),
			'integrity'  => array( 'File Integrity', $i, 'dashicons-media-code', $ic ),
			'database'   => array( 'Database Security', '', 'dashicons-database', '' ),
			'hardening'  => array( 'Hardening', $h, 'dashicons-admin-tools', $hc ),
			'activity'   => array( 'Activity Logs', '', 'dashicons-list-view', '' ),
			'backups'    => array( 'Backups', '', 'dashicons-backup', '' ),
			'incident'   => array( 'Incident Response', $inc, 'dashicons-sos', $incc ),
			'ssl'        => array( 'SSL & DNS', '', 'dashicons-admin-site-alt3', '' ),
			'woo'        => array( 'WooCommerce', 'P2', 'dashicons-cart', 'teal' ),
			'reports'    => array( 'Reports', '', 'dashicons-chart-bar', '' ),
			'settings'   => array( 'Settings', '', 'dashicons-admin-generic', '' ),
		);
	}
	private static function tab() {
		$t = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'overview'; // phpcs:ignore
		$legacy = array( 'fixes' => 'hardening', 'updates' => 'vuln', 'users' => 'login', 'alerts' => 'settings', 'all' => 'overview' );
		if ( isset( $legacy[ $t ] ) ) { $t = $legacy[ $t ]; }
		return isset( self::tabs()[ $t ] ) ? $t : 'overview';
	}
	private static function url( $tab, $anchor = '' ) {
		return admin_url( 'admin.php?page=siteshield&tab=' . $tab ) . ( $anchor ? '#' . $anchor : '' );
	}
	private static function theme() {
		$t = get_user_meta( get_current_user_id(), 'siteshield_theme', true );
		return 'light' === $t ? 'light' : 'dark';
	}
	private static function log_link( $r ) {
		$msg = strtolower( $r->message );
		if ( false !== strpos( $msg, 'content change' ) || false !== strpos( $msg, 'file changes' ) || false !== strpos( $msg, 'baseline' ) ) {
			return array( self::url( 'integrity' ), 'View details →' );
		}
		if ( 'scan' === $r->type || ( 'alert' === $r->type && false !== strpos( $msg, 'scan found' ) ) || false !== strpos( $msg, 'malicious upload' ) || false !== strpos( $msg, 'quarantin' ) ) {
			return array( self::url( 'malware', 'ss-findings' ), 'View issue →' );
		}
		if ( 'spam' === $r->type ) { return array( self::url( 'bot', 'ss-quarantine' ), 'View details →' ); }
		if ( 'login' === $r->type || false !== strpos( $msg, 'lockout' ) || false !== strpos( $msg, 'recovery' ) ) {
			return array( self::url( 'login' ), 'View details →' );
		}
		if ( in_array( $r->type, array( 'firewall', 'country' ), true ) ) { return array( self::url( 'firewall' ), 'View details →' ); }
		if ( 'bot' === $r->type ) { return array( self::url( 'bot' ), 'View details →' ); }
		if ( false !== strpos( $msg, 'vulnerability' ) || 'updates' === $r->type ) { return array( self::url( 'vuln' ), 'View details →' ); }
		if ( 'incident' === $r->type ) { return array( self::url( 'incident' ), 'View details →' ); }
		if ( 'user' === $r->type || 'content' === $r->type || false !== strpos( $msg, 'administrator' ) || false !== strpos( $msg, 'export' ) ) {
			return array( self::url( 'activity' ), 'View details →' );
		}
		return array( self::url( 'activity' ), 'View details →' );
	}


	private static function page_meta( $tab ) {
		$meta = array(
			'overview' => array( 'Overview', 'Your site security at a glance — score, alerts and what to fix first.', array() ),
			'malware' => array( 'Malware Scanner', 'Find and safely remove malicious code — quarantine first, never auto-delete on a guess.', array( 'Full scan' => 'ss-scan', 'Quarantine' => 'ss-quarantine-files', 'Scan history' => 'ss-scan-history', 'Settings' => 'ss-scanner-settings' ) ),
			'firewall' => array( 'Firewall', 'Blocks attack patterns before they reach WordPress — report-only first, then blocking.', array( 'Rules' => 'ss-fw-rules', 'Blocked requests' => 'ss-blocked', 'IP & country' => 'ss-country' ) ),
			'login' => array( 'Login Security', 'Stop brute-force and account takeover, without ever locking you out of your own site.', array( 'Brute-force' => 'ss-login-protection', 'Recovery' => 'ss-recovery', 'Custom URLs' => 'ss-custom-urls', '2FA' => 'ss-2fa', 'Users' => 'ss-users', 'Activity' => 'ss-login-activity' ) ),
			'bot' => array( 'Bot Protection', 'Automated traffic abuse is a daily cost for shops — fake crawlers, scrapers, spam sign-ups and fake checkouts.', array( 'Bot analytics' => 'ss-bot-analytics', 'Rate limits' => 'ss-bot-settings', 'Spam' => 'ss-quarantine' ) ),
			'vuln' => array( 'Vulnerability Scanner', 'Know which installed versions have known security holes — and what to update first.', array( 'Updates' => 'ss-updates', 'Vulnerabilities' => 'ss-known-vulns', 'Inventory' => 'ss-inventory' ) ),
			'integrity' => array( 'File Integrity', 'Spot unexpected file changes early, with a safe way to approve or restore.', array( 'Baseline' => 'ss-baseline', 'History' => 'ss-file-history', 'Defacement' => 'ss-defacement' ) ),
			'database' => array( 'Database Security', 'Check the database for injected content, rogue admins and suspicious records.', array( 'Scan' => 'ss-db-scan', 'Audit' => 'ss-db-audit' ) ),
			'hardening' => array( 'Hardening', 'Close the common doors attackers try first — each fix explained in plain language.', array( 'Recommendations' => 'ss-hardening-checks', 'Permissions' => 'ss-permissions', 'Settings' => 'ss-hardening-settings' ) ),
			'activity' => array( 'Activity Logs', 'Who did what, and what SiteShield blocked — searchable and exportable.', array( 'Events' => 'ss-activity-log' ) ),
			'backups' => array( 'Backups', 'A tested backup is your way back from any incident — SiteShield checks, your backup plugin stores.', array( 'Status' => 'ss-backup-status' ) ),
			'incident' => array( 'Incident Response', 'A guided, step-by-step cleanup if something goes wrong — no panic, no upsell.', array( 'Checklist' => 'ss-incident-checklist', 'Recovery actions' => 'ss-recovery-actions' ) ),
			'ssl' => array( 'SSL & DNS', 'Certificate, HTTPS and DNS records that protect logins and email trust.', array( 'Certificate' => 'ss-ssl-cert', 'Mixed content' => 'ss-mixed', 'DNS audit' => 'ss-dns' ) ),
			'woo' => array( 'WooCommerce', 'Store protection and checkout monitoring — planned for Phase 2.', array( 'Phase 2 plan' => 'ss-woo-plan' ) ),
			'reports' => array( 'Reports', 'Security reports and analytics you can understand and share.', array( 'Score breakdown' => 'ss-score-breakdown', 'History & export' => 'ss-reports-history', 'Scheduled' => 'ss-scheduled-reports' ) ),
			'settings' => array( 'Settings', 'General, notifications and integrations — sensible defaults, plain labels.', array( 'General' => 'ss-settings-general', 'Notifications' => 'ss-settings-notifications', 'Integrations' => 'ss-settings-integrations' ) ),
		);
		return $meta[ $tab ] ?? $meta['overview'];
	}
	private static function stat_card( $icon, $label, $big, $sub, $foot = '', $link = '' ) {
		$h = '<section class="ss-card ss-stat"><div class="ss-stat-label"><span class="dashicons ' . esc_attr( $icon ) . '" aria-hidden="true"></span> ' . esc_html( $label ) . '</div>'
			. '<div class="ss-stat-big">' . esc_html( $big ) . '</div><div class="ss-stat-sub">' . esc_html( $sub ) . '</div>'
			. ( $foot ? '<div class="ss-stat-foot">' . $foot . '</div>' : '' ) . '</section>'; // phpcs:ignore foot pre-escaped
		return $link ? '<a class="ss-cardlink" href="' . esc_url( $link ) . '">' . $h . '</a>' : $h;
	}
	private static function page_header( $tab ) {
		list( $title, $subtitle, $subs ) = self::page_meta( $tab );
		echo '<div class="ss-pagehead"><h2 class="ss-pagetitle">' . esc_html( $title ) . '</h2><p class="ss-pagesub">' . esc_html( $subtitle ) . '</p>';
		if ( $subs ) {
			echo '<nav class="ss-subtabs" aria-label="Subsections">';
			$first = true;
			foreach ( $subs as $label => $anchor ) {
				echo '<a class="ss-subtab' . ( $first ? ' active' : '' ) . '" href="#' . esc_attr( $anchor ) . '" data-ss-subtab>' . esc_html( $label ) . '</a>';
				$first = false;
			}
			echo '</nav>';
		}
		echo '</div>';
	}
	/** Demo-style stat row per section, real data only. */
	private static function stat_row( $tab, $score ) {
		if ( 'overview' === $tab ) { return; }
		$scan = get_option( SiteShield_Scanner::RESULT );
		$findings = count( SiteShield_Scanner::open_findings() );
		$week = time() - 7 * DAY_IN_SECONDS;
		$cards = array();
		switch ( $tab ) {
			case 'malware':
				$cards = array(
					array( 'dashicons-search', 'Last scan', is_array( $scan ) && ! empty( $scan['finished'] ) ? SiteShield_Util::ago( $scan['finished'] ) : 'Never', $findings ? $findings . ' open finding(s)' : 'No open findings', '', self::url( 'malware', 'ss-findings' ) ),
					array( 'dashicons-warning', 'Open findings', (string) $findings, $findings ? 'Review each exact issue' : 'Nothing to review', '', '' ),
					array( 'dashicons-backup', 'Items checked', is_array( $scan ) ? number_format_i18n( (int) $scan['checked'] ) : '0', 'Files, database and content', '', '' ),
				); break;
			case 'firewall':
				$cards = array(
					array( 'dashicons-shield-alt', 'Firewall mode', self::mode_label(), 'Report-only logs first' === self::mode_label() ? '' : 'Attack patterns checked on every request', '', '' ),
					array( 'dashicons-dismiss', 'Events, 7 days', number_format_i18n( SiteShield_Log::count_since( array( 'firewall', 'bot', 'country' ), $week ) ), SiteShield_Firewall::blocking() ? 'Blocked' : 'Would have blocked (report-only)', '', self::url( 'activity' ) . '&type=firewall' ),
					array( 'dashicons-admin-site-alt3', 'Country rules', (string) count( (array) SiteShield_Settings::get( 'country_rules', array() ) ), 'Bulk rules with browse/login choice', '', self::url( 'firewall', 'ss-country' ) ),
				); break;
			case 'login':
				$cards = array(
					array( 'dashicons-lock', 'Login events, 7 days', number_format_i18n( SiteShield_Log::count_since( array( 'login' ), $week ) ), 'Failures, lockouts and sign-ins', '', self::url( 'activity' ) . '&type=login' ),
					array( 'dashicons-admin-users', 'Admin 2FA', SiteShield_Checks::admins_have_2fa() ? 'On' : 'Missing', SiteShield_Checks::admins_have_2fa() ? 'Every administrator enrolled' : 'At least one admin has no 2FA', '', self::url( 'login', 'ss-2fa' ) ),
					array( 'dashicons-admin-links', 'Custom login URL', SiteShield_Settings::get( 'custom_login_slug' ) ? 'On' : 'Off', SiteShield_Settings::get( 'custom_login_slug' ) ? '/' . SiteShield_Settings::get( 'custom_login_slug' ) . '/' : 'Default wp-login.php exposed', '', self::url( 'login', 'ss-custom-urls' ) ),
				); break;
			case 'vuln':
				$idx = SiteShield_Updates::index();
				$cards = array(
					array( 'dashicons-warning', 'Known vulnerabilities', empty( $idx['synced'] ) ? 'Not checked yet' : (string) count( SiteShield_Updates::vulnerabilities() ), empty( $idx['synced'] ) ? 'Vulnerability data: not connected yet' : 'Matched locally on your site', '', self::url( 'vuln', 'ss-known-vulns' ) ),
					array( 'dashicons-update', 'Pending updates', (string) count( SiteShield_Updates::outdated() ), 'Core, plugins and themes', '', self::url( 'vuln', 'ss-updates' ) ),
					array( 'dashicons-admin-plugins', 'Installed items', (string) count( SiteShield_Updates::inventory() ), 'Core + plugins + themes', '', self::url( 'vuln', 'ss-inventory' ) ),
				); break;
			case 'integrity':
				$base = SiteShield_Integrity::baseline();
				$cards = array(
					array( 'dashicons-media-code', 'Baseline', $base ? number_format_i18n( count( $base['hashes'] ) ) . ' files' : 'Not built yet', $base ? 'Built ' . SiteShield_Util::ago( $base['built'] ) : 'Build it to spot changes', '', self::url( 'integrity', 'ss-baseline' ) ),
					array( 'dashicons-warning', 'Unexplained changes', (string) count( SiteShield_Integrity::changes() ), 'Previous vs current hash shown', '', '' ),
					array( 'dashicons-visibility', 'Content monitor', SiteShield_Settings::get( 'content_monitor' ) ? 'On' : 'Off', 'Defacement watch on key pages', '', self::url( 'integrity', 'ss-defacement' ) ),
				); break;
			case 'database':
				$cards = array(
					array( 'dashicons-database', 'Database scan', $findings ? $findings . ' finding(s)' : 'Clean / not run', 'Injected scripts and redirects', '', self::url( 'malware', 'ss-findings' ) ),
					array( 'dashicons-admin-users', 'Rogue-admin check', 'In scan', 'New admins also alert instantly', '', self::url( 'login', 'ss-users' ) ),
					array( 'dashicons-backup', 'Backups', SiteShield_Alerts::backup_status()['found'] ? 'Detected' : 'Not detected', SiteShield_Alerts::backup_status()['note'], '', self::url( 'backups' ) ),
				); break;
			case 'hardening':
				$open = 0; foreach ( $score['categories'] as $cat ) { if ( 'hardening' === $cat['key'] ) { foreach ( $cat['checks'] as $c ) { if ( 'fail' === $c['status'] ) { $open++; } } } }
				$cards = array(
					array( 'dashicons-admin-tools', 'Open hardening fixes', (string) $open, $open ? 'Each fix explained below' : 'Everything checked is passing', '', self::url( 'hardening', 'ss-hardening-checks' ) ),
					array( 'dashicons-lock', 'File editor', SiteShield_Hardening::file_editor_disabled() ? 'Disabled' : 'Enabled', 'Code editing from wp-admin', '', '' ),
					array( 'dashicons-admin-network', 'Security headers', SiteShield_Settings::get( 'security_headers' ) ? 'On' : 'Off', 'CSP staged report-only first', '', '' ),
				); break;
			case 'activity':
				$cards = array(
					array( 'dashicons-list-view', 'Log rows kept', number_format_i18n( SiteShield_Log::rows() ), 'Retention ' . SiteShield_Settings::get( 'log_retention_days', 90 ) . ' days', '', '' ),
					array( 'dashicons-warning', 'Events, 7 days', number_format_i18n( SiteShield_Log::count_since( array( 'firewall', 'bot', 'login', 'spam', 'alert' ), $week ) ), 'Attacks, logins and spam', '', '' ),
					array( 'dashicons-download', 'Export', 'CSV', 'Search, filter, then export', '', self::url( 'activity', 'ss-activity-log' ) ),
				); break;
			case 'backups':
				$b = SiteShield_Alerts::backup_status();
				$cards = array(
					array( 'dashicons-backup', 'Backup plugin', $b['found'] ? $b['plugin'] : 'Not detected', $b['note'], '', '' ),
					array( 'dashicons-cloud', 'Encryption & off-site', 'Not checked yet', 'Verify in your backup plugin', '', '' ),
					array( 'dashicons-yes-alt', 'Restore tested', 'Your check', 'Test a restore before you need it', '', '' ),
				); break;
			case 'incident':
				$cards = array(
					array( 'dashicons-sos', 'Open findings', (string) $findings, $findings ? 'Start the checklist below' : 'No active incident from scans', '', self::url( 'malware', 'ss-findings' ) ),
					array( 'dashicons-list-view', 'Guided checklist', 'Step by step', 'Quarantine, clean, restore, harden', '', self::url( 'incident', 'ss-incident-checklist' ) ),
					array( 'dashicons-download', 'Incident report', 'Exportable', 'Timeline for your records/host', '', '' ),
				); break;
			case 'ssl':
				$ssl = get_transient( 'ss_ssl_info' );
				$https = is_ssl() || 0 === strpos( home_url(), 'https://' );
				$cards = array(
					array( 'dashicons-lock', 'HTTPS', $https ? 'On' : 'Off', $https ? 'Logins encrypted' : 'Install an SSL certificate', '', self::url( 'ssl', 'ss-ssl-cert' ) ),
					array( 'dashicons-admin-site-alt3', 'Certificate', is_array( $ssl ) && ! empty( $ssl['valid_to'] ) ? wp_date( 'Y-m-d', $ssl['valid_to'] ) : 'Not checked yet', is_array( $ssl ) && ! empty( $ssl['issuer'] ) ? 'Issuer: ' . $ssl['issuer'] : 'Checked in background, cached daily', '', '' ),
					array( 'dashicons-email-alt', 'DNS / email trust', 'SPF + DMARC', 'Checked in background, cached daily', '', self::url( 'ssl', 'ss-dns' ) ),
				); break;
			case 'woo':
				$cards = array(
					array( 'dashicons-cart', 'WooCommerce guard', 'Phase 2', 'Not built yet — no checkout code', '', '' ),
					array( 'dashicons-shield', 'General protection', 'Active', 'Login, firewall, malware, hardening', '', self::url( 'overview' ) ),
					array( 'dashicons-money-alt', 'Payments', 'Untouched', 'Callbacks never interfered with', '', '' ),
				); break;
			case 'reports':
				$cards = array(
					array( 'dashicons-chart-bar', 'Security score', $score['score'] . '/100', $score['band'], '', self::url( 'reports', 'ss-score-breakdown' ) ),
					array( 'dashicons-warning', 'Open fixes', (string) $score['open'], $score['unavailable'] . ' pts not checked yet', '', '' ),
					array( 'dashicons-email-alt', 'Weekly summary', SiteShield_Settings::get( 'weekly_report' ) ? 'On' : 'Off', 'Plain-language email digest', '', self::url( 'reports', 'ss-scheduled-reports' ) ),
				); break;
			case 'settings':
				$cards = array(
					array( 'dashicons-admin-generic', 'Firewall mode', self::mode_label(), 'Change in Firewall section', '', self::url( 'firewall' ) ),
					array( 'dashicons-email-alt', 'Email alerts', SiteShield_Settings::get( 'alert_email_enabled' ) ? 'On' : 'Off', 'Lockouts, findings, new admins', '', self::url( 'settings', 'ss-settings-notifications' ) ),
					array( 'dashicons-admin-plugins', 'Integrations', 'Honest status', 'Not-connected items labelled', '', self::url( 'settings', 'ss-settings-integrations' ) ),
				); break;
		}
		if ( ! $cards ) { return; }
		echo '<div class="ss-grid ss-grid-3 ss-statrow">';
		foreach ( $cards as $c ) { echo self::stat_card( $c[0], $c[1], $c[2], $c[3], $c[4], $c[5] ); } // phpcs:ignore escaped in helper
		echo '</div>';
	}

	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( esc_html__( 'No permission.', 'siteshield' ) ); }
		$tab = self::tab();
		$score = SiteShield_Score::compute();
		$uptime = get_option( 'siteshield_uptime', array() );
		$scan = get_option( SiteShield_Scanner::RESULT );
		$idx = SiteShield_Updates::index();
		$theme = self::theme();
		global $wp_version;
		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		$alerts_n = count( SiteShield_Scanner::open_findings() ) + $score['open'];

		echo '<div class="wrap ss-wrap" data-ss-theme="' . esc_attr( $theme ) . '">';
		echo '<h1 class="screen-reader-text">SiteShield</h1>';
		echo '<div class="ss-notices" id="ss-notices"></div>';
		echo '<div class="ss-shell">';
		// Sidebar: branding, nav with badges, collapse, score footer (demo parity).
		echo '<button type="button" class="ss-hamburger" data-ss-menu aria-expanded="false">☰ Menu</button>';
		echo '<aside class="ss-sidebar" id="ss-sidebar">';
		echo '<div class="ss-sidebrand"><span class="ss-logo"><img src="' . esc_url( SITESHIELD_URL . 'assets/logo.png' ) . '" alt="SiteShield logo" width="42" height="42"></span><span class="ss-sidebrand-text"><strong>SiteShield</strong><small>WordPress security</small></span></div>';
		echo '<nav class="ss-nav" aria-label="SiteShield sections">';
		foreach ( self::tabs() as $key => $t ) {
			echo '<a class="ss-navlink' . ( $key === $tab ? ' active' : '' ) . '" href="' . esc_url( self::url( $key ) ) . '" title="' . esc_attr( $t[0] ) . '">'
				. '<span class="dashicons ' . esc_attr( $t[2] ) . '" aria-hidden="true"></span><span class="ss-navlabel">' . esc_html( $t[0] ) . '</span>';
			if ( '' !== $t[1] ) { echo '<span class="ss-badge ss-badge-' . esc_attr( $t[3] ?: 'red' ) . '">' . esc_html( $t[1] ) . '</span>'; }
			echo '</a>';
		}
		echo '</nav>';
		echo '<button type="button" class="ss-collapse" data-ss-collapse aria-expanded="true">Collapse menu</button>';
		echo '<div class="ss-sidefoot"><div>Score <strong class="ss-teal">' . esc_html( $score['score'] . '/100' ) . '</strong> · ' . esc_html( $score['band'] ) . '</div>'
			. '<div>Firewall: <strong>' . esc_html( self::mode_label() ) . '</strong></div>'
			. '<div>Last scan: <strong>' . esc_html( is_array( $scan ) && ! empty( $scan['finished'] ) ? SiteShield_Util::ago( $scan['finished'] ) : 'never' ) . '</strong></div>'
			. '<a href="' . esc_url( self::url( 'vuln' ) ) . '">' . esc_html( ! empty( $idx['synced'] ) ? 'Vulnerability data: synced ' . SiteShield_Util::ago( $idx['synced'] ) : 'Vulnerability data: not connected yet' ) . '</a>'
			. '<div class="ss-sidever">v' . esc_html( SITESHIELD_VERSION ) . ' · real site data</div></div>';
		echo '</aside>';

		echo '<div class="ss-content">';
		// Top bar: site pill + colour switch + bell + quick scan (demo parity, not sticky).
		echo '<div class="ss-topbar">';
		echo '<div class="ss-sitepill"><span class="ss-livedot" aria-hidden="true"></span><span class="ss-sitemeta"><strong>' . esc_html( $host ) . '</strong><small>WordPress ' . esc_html( $wp_version ) . ' · PHP ' . esc_html( PHP_VERSION ) . '</small></span>';
		if ( ! empty( $uptime ) ) {
			echo '<span class="ss-pill ' . ( ! empty( $uptime['ok'] ) ? 'ss-pill-online' : 'ss-pill-offline' ) . '">' . ( ! empty( $uptime['ok'] ) ? 'SITE ONLINE' : 'SITE OFFLINE' ) . '</span>';
		} else {
			echo '<span class="ss-pill ss-pill-unknown">SITE STATUS NOT CHECKED</span>';
		}
		echo '<span class="ss-pill ss-pill-real">REAL SITE DATA</span></div>';
		echo '<div class="ss-topright">';
		echo '<form method="post" class="ss-inline ss-theme-switch" role="group" aria-label="Colour switch">'
			. wp_nonce_field( 'siteshield_action', '_ss_nonce', true, false )
			. '<input type="hidden" name="ss_action" value="set_theme">'
			. '<button type="submit" name="theme" value="dark" class="ss-theme-btn' . ( 'dark' === $theme ? ' active' : '' ) . '" data-ss-set-theme="dark" aria-pressed="' . ( 'dark' === $theme ? 'true' : 'false' ) . '">☾ Dark</button>'
			. '<button type="submit" name="theme" value="light" class="ss-theme-btn' . ( 'light' === $theme ? ' active' : '' ) . '" data-ss-set-theme="light" aria-pressed="' . ( 'light' === $theme ? 'true' : 'false' ) . '">☀ Light</button>'
			. '</form>';
		echo '<a class="ss-bell" href="' . esc_url( self::url( 'activity' ) ) . '" aria-label="Alerts and activity"><span class="dashicons dashicons-bell" aria-hidden="true"></span>'
			. ( $alerts_n ? '<span class="ss-bell-badge">' . esc_html( $alerts_n ) . '</span>' : '' ) . '</a>';
		echo self::action_form( 'run_scan', 'Run quick scan', 'ss-btn ss-btn-primary ss-btn-scan', array( 'mode' => 'quick' ) );
		echo '</div></div>';

		echo '<main class="ss-main">';
		if ( isset( $_GET['ss_msg'] ) ) { // phpcs:ignore
			echo '<div class="ss-notice ss-notice-ok" role="status">' . esc_html( sanitize_text_field( wp_unslash( $_GET['ss_msg'] ) ) ) . '</div>'; // phpcs:ignore
		}
		if ( isset( $_GET['ss_err'] ) ) { // phpcs:ignore
			echo '<div class="ss-notice ss-notice-err" role="alert">' . esc_html( sanitize_text_field( wp_unslash( $_GET['ss_err'] ) ) ) . '</div>'; // phpcs:ignore
		}
		self::page_header( $tab );
		self::stat_row( $tab, $score );
		$method = 'screen_' . $tab;
		self::$method();
		echo '<p class="ss-foot">SiteShield is a test build. No plugin alone can promise 100% protection — pair it with a CDN (DDoS), good hosting and tested off-site backups. WooCommerce protection is Phase 2.</p>';
		echo '</main></div></div></div>';
	}

	private static function mode_label() {
		$mode = SiteShield_Settings::get( 'firewall_mode', 'report' );
		return 'strict' === $mode ? 'Strict (blocking)' : ( 'block' === $mode ? 'Blocking' : 'Report-only' );
	}
	private static function action_form( $action, $label, $class = 'ss-btn', $fields = array(), $confirm = '' ) {
		$h = '<form method="post" class="ss-inline" action="' . esc_url( admin_url( 'admin.php?page=siteshield&tab=' . self::tab() ) ) . '">';
		$h .= wp_nonce_field( 'siteshield_action', '_ss_nonce', true, false );
		$h .= '<input type="hidden" name="ss_action" value="' . esc_attr( $action ) . '">';
		foreach ( $fields as $k => $v ) { $h .= '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( $v ) . '">'; }
		$h .= '<button type="submit" class="' . esc_attr( $class ) . '"' . ( $confirm ? ' data-ss-confirm="' . esc_attr( $confirm ) . '"' : '' ) . '>' . esc_html( $label ) . '</button></form>';
		return $h;
	}
	private static function card( $title, $body, $id = '', $link = '' ) {
		echo '<section class="ss-card"' . ( $id ? ' id="' . esc_attr( $id ) . '"' : '' ) . '><div class="ss-card-head"><h2>' . esc_html( $title ) . '</h2>'
			. ( $link ? '<a class="ss-viewlink" href="' . esc_url( $link ) . '">View →</a>' : '' ) . '</div>' . $body . '</section>'; // phpcs:ignore -- body built with escaping.
	}
	private static function toggle_row( $name, $label, $desc ) {
		$v = SiteShield_Settings::get( $name );
		return '<label class="ss-toggle"><input type="checkbox" name="' . esc_attr( $name ) . '" value="1"' . checked( $v, 1, false ) . '> <span><strong>' . esc_html( $label ) . '</strong><small>' . esc_html( $desc ) . '</small></span></label>';
	}
	private static function settings_form_open( $action ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin.php?page=siteshield&tab=' . self::tab() ) ) . '">';
		wp_nonce_field( 'siteshield_action', '_ss_nonce' );
		echo '<input type="hidden" name="ss_action" value="' . esc_attr( $action ) . '">';
	}
	private static function options( $map, $current ) {
		$h = '';
		foreach ( $map as $v => $label ) { $h .= '<option value="' . esc_attr( $v ) . '"' . selected( $current, $v, false ) . '>' . esc_html( $label ) . '</option>'; }
		return $h;
	}
	private static function ring( $pct, $big, $sub ) {
		$pct = max( 0, min( 100, (int) $pct ) );
		return '<div class="ss-ring" style="--p:' . esc_attr( $pct ) . '" role="img" aria-label="' . esc_attr( $big . ' ' . $sub ) . '"><div class="ss-ring-in"><strong>' . esc_html( $big ) . '</strong><small>' . esc_html( $sub ) . '</small></div></div>';
	}
	private static function sev_pill( $severity ) {
		$map = array( 'alert' => array( 'High', 'ss-sev-high' ), 'warn' => array( 'Medium', 'ss-sev-medium' ), 'info' => array( 'Low', 'ss-sev-low' ) );
		$m = $map[ $severity ] ?? $map['info'];
		return '<span class="ss-sev ' . esc_attr( $m[1] ) . '">' . esc_html( $m[0] ) . '</span>';
	}
	private static function status_word( $status ) {
		if ( 'pass' === $status ) { return '<span class="ss-status ss-ok">PASS</span>'; }
		if ( 'unavailable' === $status ) { return '<span class="ss-status ss-unknown">NOT CHECKED YET</span>'; }
		return '<span class="ss-status ss-bad">FIX</span>';
	}
	private static function findings_html( $findings, $with_actions = true ) {
		$body = '';
		foreach ( $findings as $f ) {
			list( $severity, $what, $action ) = SiteShield_Scanner::explain( $f['kind'] ?? '' );
			$body .= '<div class="ss-finding"><div class="ss-finding-head"><span class="ss-sev ss-sev-' . esc_attr( strtolower( $severity ) ) . '">' . esc_html( $severity ) . '</span> <strong>' . esc_html( $f['title'] ) . '</strong>'
				. ' <span class="ss-confidence">Confidence: ' . esc_html( SiteShield_Scanner::confidence( $f['kind'] ?? '' ) ) . '</span></div>';
			$body .= '<p class="ss-finding-detail"><code>' . esc_html( $f['detail'] ?? '' ) . '</code></p>';
			$body .= '<p><strong>What this is:</strong> ' . esc_html( $what ) . '<br><strong>Recommended action:</strong> ' . esc_html( $action ) . '</p>';
			if ( $with_actions ) {
				$body .= '<div class="ss-finding-actions">';
				if ( in_array( $f['kind'], array( 'db_script', 'hidden_link' ), true ) && ! empty( $f['post_id'] ) ) {
					$body .= self::action_form( 'clean_post', 'Clean', 'ss-btn ss-btn-primary', array( 'post_id' => $f['post_id'] ), 'Back up the original, then remove only the injected fragment?' );
					$body .= ' <a class="ss-btn" href="' . esc_url( get_edit_post_link( $f['post_id'] ) ) . '">Open post</a>';
				}
				if ( 'spam_page' === $f['kind'] && ! empty( $f['post_id'] ) ) {
					$body .= '<a class="ss-btn" href="' . esc_url( get_edit_post_link( $f['post_id'] ) ) . '">Review post</a>';
				}
				if ( in_array( $f['kind'], array( 'php_in_uploads', 'unknown_php', 'code_suspicious' ), true ) && ! empty( $f['file'] ) ) {
					$body .= self::action_form( 'quarantine_file', 'Quarantine (reversible)', 'ss-btn ss-btn-primary', array( 'file' => $f['file'] ) ) . ' '
						. self::action_form( 'delete_file', 'Delete', 'ss-btn', array( 'file' => $f['file'] ), 'Delete this file permanently? Quarantine is reversible and safer.' );
				}
				if ( in_array( $f['kind'], array( 'core_modified', 'core_missing' ), true ) && ! empty( $f['file'] ) ) {
					$body .= self::action_form( 'repair_file', 'Repair to official', 'ss-btn ss-btn-primary', array( 'file' => $f['file'] ) );
				}
				if ( 'db_redirect' === $f['kind'] ) {
					$body .= '<a class="ss-btn ss-btn-primary" href="' . esc_url( admin_url( 'options-general.php' ) ) . '">Check site URL settings</a>';
				}
				if ( 'rogue_admin' === $f['kind'] && ! empty( $f['user_id'] ) ) {
					$body .= '<a class="ss-btn" href="' . esc_url( self::url( 'login', 'ss-users' ) ) . '">Review users</a>';
				}
				$body .= '</div>';
			}
			$body .= '</div>';
		}
		return $body;
	}

	/* ---------------- Overview ---------------- */
	private static function screen_overview() {
		$score = SiteShield_Score::compute();
		$scan = get_option( SiteShield_Scanner::RESULT );
		$findings = SiteShield_Scanner::open_findings();
		$vulns = SiteShield_Updates::vulnerabilities();
		$idx = SiteShield_Updates::index();
		$threats30 = SiteShield_Log::count_since( array( 'firewall', 'bot', 'country' ), time() - 30 * DAY_IN_SECONDS );
		$blocked_note = SiteShield_Firewall::blocking() ? 'blocked' : 'would have blocked (report-only)';
		$backup = SiteShield_Alerts::backup_status();

		echo '<p class="ss-verdict">' . esc_html( SiteShield_Score::verdict() ) . '</p>';
		if ( $findings ) {
			$first = $findings[0];
			echo '<div class="ss-issue-banner" role="alert"><div><strong>' . esc_html( count( $findings ) . ' issue' . ( count( $findings ) > 1 ? 's' : '' ) . ' needs review: ' . ( $first['title'] ?? 'Finding' ) ) . '</strong>'
				. ( ! empty( $first['detail'] ) ? ' — ' . esc_html( $first['detail'] ) : '' )
				. ( count( $findings ) > 1 ? '<br><small>Also: ' . esc_html( SiteShield_Scanner::breakdown( array_slice( $findings, 1 ), 2, 160 ) ) . '</small>' : '' )
				. '</div><a class="ss-btn ss-btn-primary" href="' . esc_url( self::url( 'malware', 'ss-findings' ) ) . '">Review issue →</a></div>';
		}

		// Top 4 cards.
		echo '<div class="ss-grid ss-grid-4">';
		$body = '<a class="ss-cardlink" href="' . esc_url( self::url( 'reports', 'ss-score-breakdown' ) ) . '">'
			. self::ring( $score['score'], $score['score'] . '/100', $score['band'] ) . '</a>'
			. '<ul class="ss-ministats"><li><span>Points earned</span><strong>' . esc_html( $score['earned'] . '/' . $score['available'] ) . '</strong></li>'
			. '<li><span>Open fixes</span><strong>' . esc_html( $score['open'] ) . '</strong></li>'
			. '<li><span>Not checked yet</span><strong>' . esc_html( $score['unavailable'] . ' pts' ) . '</strong></li></ul>'
			. '<p class="ss-note">Unavailable checks are excluded, never counted as a pass. <a href="' . esc_url( self::url( 'reports', 'ss-score-breakdown' ) ) . '">Score breakdown →</a></p>';
		self::card( 'Security score', $body );

		$body = '<a class="ss-cardlink" href="' . esc_url( self::url( 'firewall' ) ) . '">'
			. self::ring( min( 100, $threats30 ), number_format_i18n( $threats30 ), $blocked_note ) . '</a>'
			. '<ul class="ss-ministats"><li><span>Last 30 days</span><strong>' . esc_html( $threats30 ) . '</strong></li>'
			. '<li><span>Firewall mode</span><strong>' . esc_html( self::mode_label() ) . '</strong></li></ul>';
		self::card( 'Threats blocked', $body );

		$login_alerts = SiteShield_Log::search( '', 'login', '', 4 );
		$body = '';
		if ( ! $login_alerts ) { $body .= '<p class="ss-empty">No login events yet. Failed logins, lockouts and sign-ins will appear here.</p>'; }
		foreach ( $login_alerts as $r ) {
			$body .= '<div class="ss-alertrow">' . self::sev_pill( $r->severity ) . '<div><a class="ss-loglink" href="' . esc_url( self::url( 'login' ) ) . '">' . esc_html( $r->message ) . '</a><small>' . esc_html( SiteShield_Util::ago( $r->ts ) ) . '</small></div></div>';
		}
		$body .= '<p><a class="ss-viewlink" href="' . esc_url( self::url( 'activity' ) . '&type=login' ) . '">All login activity →</a></p>';
		self::card( 'Login alerts', $body );

		$scan_clean = is_array( $scan ) && ! $findings;
		$body = '<a class="ss-cardlink" href="' . esc_url( self::url( 'malware' ) ) . '">'
			. self::ring( $scan_clean ? 100 : ( $findings ? 40 : 0 ), is_array( $scan ) && ! empty( $scan['finished'] ) ? SiteShield_Util::ago( $scan['finished'] ) : 'Never', $findings ? count( $findings ) . ' open finding(s)' : ( is_array( $scan ) ? 'No malware detected' : 'Run a scan' ) ) . '</a>'
			. '<ul class="ss-ministats"><li><span>Vulnerabilities</span><strong>' . esc_html( empty( $idx['synced'] ) ? 'Not connected yet' : count( $vulns ) . ' require attention' ) . '</strong></li>'
			. '<li><span>Items checked</span><strong>' . esc_html( is_array( $scan ) ? (int) $scan['checked'] : 0 ) . '</strong></li></ul>'
			. self::action_form( 'run_scan', 'Full scan', 'ss-btn ss-btn-primary', array( 'mode' => 'full' ) ) . ' '
			. self::action_form( 'run_scan', 'Quick scan', 'ss-btn', array( 'mode' => 'quick' ) );
		self::card( 'Last malware scan', $body );
		echo '</div>';

		// Risk gauge + threat timeline + incident progress.
		echo '<div class="ss-grid ss-grid-3">';
		$risk = 100 - $score['score'];
		$body = self::ring( $risk, (string) $risk, $risk <= 10 ? 'Low risk' : ( $risk <= 25 ? 'Medium risk' : 'High risk' ) )
			. '<ul class="ss-ministats">';
		foreach ( $score['categories'] as $cat ) {
			$pct = $cat['available'] ? (int) round( $cat['earned'] / $cat['available'] * 100 ) : null;
			$body .= '<li><span>' . esc_html( $cat['label'] ) . '</span><strong>' . esc_html( null === $pct ? 'Not checked yet' : ( $pct >= 90 ? 'Low' : ( $pct >= 70 ? 'Medium' : 'High' ) ) ) . '</strong></li>';
		}
		$body .= '</ul>';
		self::card( 'Risk', $body, '', self::url( 'reports', 'ss-score-breakdown' ) );

		$recent = SiteShield_Log::recent( 6 );
		$body = '<ol class="ss-timeline-h">';
		if ( ! $recent ) { $body .= '<li class="ss-empty">No events yet — the timeline fills as things happen.</li>'; }
		foreach ( $recent as $r ) {
			list( $link_url ) = self::log_link( $r );
			$body .= '<li><span class="ss-dot ss-' . esc_attr( $r->severity ) . '"></span><div><a class="ss-loglink" href="' . esc_url( $link_url ) . '">' . esc_html( $r->message ) . '</a><small>' . esc_html( wp_date( 'H:i', $r->ts ) . ' · ' . SiteShield_Util::ago( $r->ts ) ) . '</small></div></li>';
		}
		$body .= '</ol><p class="ss-legend"><span class="ss-dot ss-alert"></span> High <span class="ss-dot ss-warn"></span> Medium <span class="ss-dot ss-info"></span> Low</p>';
		self::card( 'Threat timeline', $body, '', self::url( 'activity' ) );

		$state = SiteShield_Audit::incident_state();
		$steps = SiteShield_Audit::incident_steps();
		$done = 0;
		foreach ( array_keys( $steps ) as $k ) { if ( ! empty( $state[ $k ]['done'] ) ) { $done++; } }
		$body = self::ring( (int) round( $done / max( 1, count( $steps ) ) * 100 ), $done . '/' . count( $steps ), 'steps done' )
			. '<ol class="ss-steps">';
		foreach ( $steps as $k => $label ) {
			$body .= '<li class="' . ( ! empty( $state[ $k ]['done'] ) ? 'done' : '' ) . '">' . esc_html( ucfirst( $k ) ) . '</li>';
		}
		$body .= '</ol><p><a class="ss-viewlink" href="' . esc_url( self::url( 'incident' ) ) . '">Open guided checklist →</a></p>';
		self::card( 'Incident response', $body );
		echo '</div>';

		// 1. Security activity graph.
		$daily = SiteShield_Log::daily_counts( 14 );
		$max = 1;
		foreach ( $daily as $d ) { $max = max( $max, $d['attacks'] + $d['logins'] + $d['spam'] ); }
		$body = '<div class="ss-graph" role="img" aria-label="Security activity, last 14 days">';
		foreach ( $daily as $d ) {
			$total = $d['attacks'] + $d['logins'] + $d['spam'];
			$body .= '<div class="ss-barcol" title="' . esc_attr( wp_date( 'M j', $d['day'] ) . ': ' . $d['attacks'] . ' attacks, ' . $d['logins'] . ' login, ' . $d['spam'] . ' spam' ) . '">'
				. '<div class="ss-barstack" style="height:' . esc_attr( max( 2, (int) round( $total / $max * 100 ) ) ) . '%">'
				. '<i class="ss-seg-attacks" style="flex:' . esc_attr( max( 0, $d['attacks'] ) ) . '"></i>'
				. '<i class="ss-seg-logins" style="flex:' . esc_attr( max( 0, $d['logins'] ) ) . '"></i>'
				. '<i class="ss-seg-spam" style="flex:' . esc_attr( max( 0, $d['spam'] ) ) . '"></i></div>'
				. '<small>' . esc_html( wp_date( 'j', $d['day'] ) ) . '</small></div>';
		}
		$body .= '</div><p class="ss-legend"><span class="ss-swatch ss-seg-attacks"></span> Attacks/bots <span class="ss-swatch ss-seg-logins"></span> Login <span class="ss-swatch ss-seg-spam"></span> Spam · real log counts, 14 days</p>';
		self::card( '1 · Security activity graph', $body, '', self::url( 'activity' ) );

		// Recent alerts table.
		$alerts = SiteShield_Log::recent( 8 );
		$body = '<table class="ss-table"><thead><tr><th>Time</th><th>Severity</th><th>Category</th><th>Alert</th><th>Status</th></tr></thead><tbody>';
		if ( ! $alerts ) { $body .= '<tr><td colspan="5" class="ss-empty">No alerts yet.</td></tr>'; }
		foreach ( $alerts as $r ) {
			list( $link_url ) = self::log_link( $r );
			$body .= '<tr><td>' . esc_html( wp_date( 'H:i', $r->ts ) ) . '</td><td>' . self::sev_pill( $r->severity ) . '</td><td>' . esc_html( ucfirst( $r->type ) ) . '</td>'
				. '<td><a class="ss-loglink" href="' . esc_url( $link_url ) . '">' . esc_html( $r->message ) . '</a></td>'
				. '<td><span class="ss-pill ss-pill-status">' . esc_html( 'alert' === $r->severity ? 'New' : ( 'warn' === $r->severity ? 'Review' : 'Logged' ) ) . '</span></td></tr>';
		}
		$body .= '</tbody></table>';
		self::card( 'Recent alerts', $body, '', self::url( 'activity' ) );

		echo '<div class="ss-grid ss-grid-2">';
		// 2. Recent threats.
		$threats = array_merge(
			SiteShield_Log::search( '', 'firewall', '', 3 ),
			SiteShield_Log::search( '', 'bot', '', 2 ),
			SiteShield_Log::search( '', 'country', '', 2 )
		);
		usort( $threats, static function ( $a, $b ) { return $b->id <=> $a->id; } );
		$body = '';
		if ( ! $threats ) { $body .= '<p class="ss-empty">No threats recorded yet. Blocked/would-have-blocked events will appear here.</p>'; }
		foreach ( array_slice( $threats, 0, 5 ) as $r ) {
			$body .= '<div class="ss-alertrow">' . self::sev_pill( $r->severity ) . '<div><a class="ss-loglink" href="' . esc_url( self::url( 'firewall' ) ) . '">' . esc_html( $r->message ) . '</a><small>' . esc_html( SiteShield_Util::ago( $r->ts ) . ( $r->ip ? ' · ' . $r->ip : '' ) ) . '</small></div></div>';
		}
		self::card( '2 · Recent threats', $body, '', self::url( 'firewall' ) );

		// 3. Vulnerability summary.
		$body = '';
		if ( empty( $idx['synced'] ) ) {
			$body .= '<p class="ss-note"><strong>Vulnerability data: not connected yet.</strong> Outdated-item warnings still work; known-hole matching starts when your index server is connected. No fake data is shown.</p>';
		}
		$outdated = SiteShield_Updates::outdated();
		$body .= '<ul class="ss-ministats"><li><span>Known vulnerable</span><strong>' . esc_html( empty( $idx['synced'] ) ? 'Not checked yet' : count( $vulns ) ) . '</strong></li>'
			. '<li><span>Pending updates</span><strong>' . esc_html( count( $outdated ) ) . '</strong></li></ul>';
		foreach ( array_slice( $vulns, 0, 3 ) as $v ) {
			$body .= '<div class="ss-fixrow"><span>' . esc_html( ( $v['installed_name'] ?? $v['slug'] ) . ' ' . ( $v['installed_version'] ?? '' ) ) . '</span><span>' . esc_html( ( $v['severity'] ?? '' ) . ( ! empty( $v['fixed_in'] ) ? ' · fixed in ' . $v['fixed_in'] : ' · no fix yet' ) ) . '</span></div>';
		}
		self::card( '3 · Vulnerability summary', $body, '', self::url( 'vuln' ) );

		// 4. Malware scan status.
		$state = get_option( SiteShield_Scanner::STATE );
		$body = '<p>' . ( is_array( $state ) && ! empty( $state['stage'] )
			? 'Scan running in background chunks (stage: ' . esc_html( $state['stage'] ) . ', ' . esc_html( $state['checked'] ) . ' checked).'
			: 'Last scan: <strong>' . esc_html( is_array( $scan ) && ! empty( $scan['finished'] ) ? wp_date( 'Y-m-d H:i', $scan['finished'] ) . ' · ' . count( $findings ) . ' open finding(s) · ' . $scan['checked'] . ' items checked' : 'never' ) . '</strong>' ) . '</p>'
			. self::action_form( 'run_scan', 'Full scan', 'ss-btn ss-btn-primary', array( 'mode' => 'full' ) ) . ' '
			. self::action_form( 'run_scan', 'Quick scan', 'ss-btn', array( 'mode' => 'quick' ) );
		self::card( '4 · Malware scan status', $body, '', self::url( 'malware' ) );

		// 5. File modification alerts.
		$changes = SiteShield_Integrity::changes();
		$content_changes = (array) get_option( 'siteshield_content_changes', array() );
		$body = '';
		if ( ! SiteShield_Integrity::baseline() ) {
			$body .= '<p class="ss-empty">File baseline not built yet — build it to spot unexpected plugin/theme/config changes.</p>'
				. self::action_form( 'baseline_build', 'Build baseline now', 'ss-btn ss-btn-primary' );
		} elseif ( ! $changes && ! $content_changes ) {
			$body .= '<p class="ss-ok">No unexplained file or content changes.</p>';
		} else {
			foreach ( array_slice( $changes, 0, 4 ) as $c ) {
				$body .= '<div class="ss-fixrow"><span>' . esc_html( ucfirst( $c['type'] ) . ': ' . $c['file'] ) . '</span></div>';
			}
			foreach ( $content_changes as $c ) {
				$body .= '<div class="ss-fixrow"><span>Content changed: ' . esc_html( $c['title'] ) . '</span></div>';
			}
		}
		self::card( '5 · File modification alerts', $body, '', self::url( 'integrity' ) );

		// 6. Firewall statistics.
		$origins = SiteShield_Log::origins( time() - 7 * DAY_IN_SECONDS );
		$countries = SiteShield_Util::countries();
		$body = '<ul class="ss-ministats"><li><span>Mode</span><strong>' . esc_html( self::mode_label() ) . '</strong></li>'
			. '<li><span>Events today</span><strong>' . esc_html( SiteShield_Log::count_since( array( 'firewall', 'bot', 'country' ), time() - DAY_IN_SECONDS ) ) . '</strong></li></ul>';
		if ( ! $origins ) { $body .= '<p class="ss-empty">No attack origins in 7 days. Country shows when a CDN/provider supplies it (not connected yet otherwise).</p>'; }
		$max = $origins ? max( array_column( $origins, 'c' ) ) : 1;
		foreach ( $origins as $o ) {
			$name = $o->country ? ( $countries[ $o->country ] ?? $o->country ) : 'Unknown country';
			$body .= '<div class="ss-origin"><span>' . esc_html( $name . ' · ' . $o->ip ) . '</span><div class="ss-bar"><i style="width:' . esc_attr( round( $o->c / $max * 100 ) ) . '%"></i></div><strong>' . esc_html( $o->c ) . '</strong></div>';
		}
		self::card( '6 · Firewall statistics', $body, '', self::url( 'firewall' ) );

		// 7. Recommendations.
		$body = '';
		$fixes = SiteShield_Score::top_fixes( 5 );
		if ( ! $fixes ) { $body .= '<p class="ss-ok">Nothing to fix right now.</p>'; }
		foreach ( $fixes as $c ) {
			$body .= '<div class="ss-fixrow"><div><strong>' . esc_html( $c['label'] ) . '</strong> <span class="ss-pts">+' . esc_html( $c['points'] ) . ' pts</span><br><small>' . esc_html( $c['detail'] ) . '</small></div>';
			$body .= $c['fix'] ? self::action_form( 'fix', 'Fix now', 'ss-btn ss-btn-primary', array( 'fix_id' => $c['fix'] ) )
				: '<a class="ss-btn" href="' . esc_url( self::url( $c['tab'] ?: 'hardening' ) ) . '">Review</a>';
			$body .= '</div>';
		}
		$body .= self::action_form( 'fix_all_safe', 'Fix all safe items', 'ss-btn' );
		self::card( '7 · Security recommendations', $body, '', self::url( 'hardening' ) );

		// 8. Backup status.
		$body = '<p>' . esc_html( $backup['note'] ) . '</p>'
			. '<p class="ss-note">SiteShield detects/integrates backups; it is not a backup product. Encryption/off-site status: not checked yet — verify and test a restore in your backup plugin.</p>';
		self::card( '8 · Backup status', $body, '', self::url( 'backups' ) );

		// 9. Recent administrator activities.
		$admin_events = array_merge( SiteShield_Log::search( '', 'user', '', 4 ), SiteShield_Log::search( '', 'system', '', 3 ) );
		usort( $admin_events, static function ( $a, $b ) { return $b->id <=> $a->id; } );
		$body = '';
		if ( ! $admin_events ) { $body .= '<p class="ss-empty">No administrator events yet.</p>'; }
		foreach ( array_slice( $admin_events, 0, 5 ) as $r ) {
			$body .= '<div class="ss-alertrow">' . self::sev_pill( $r->severity ) . '<div><a class="ss-loglink" href="' . esc_url( self::url( 'activity' ) ) . '">' . esc_html( $r->message ) . '</a><small>' . esc_html( SiteShield_Util::ago( $r->ts ) ) . '</small></div></div>';
		}
		self::card( '9 · Recent administrator activities', $body, '', self::url( 'activity' ) );
		echo '</div>';

		$body = '<div class="ss-threats">';
		foreach ( SiteShield_Checks::threats() as $t ) {
			$cls = 'Strong' === $t[1] ? 'ss-ok' : ( 'Partial' === $t[1] ? 'ss-warn' : 'ss-info' );
			$body .= '<div><span>' . esc_html( $t[0] ) . '</span><strong class="' . esc_attr( $cls ) . '">' . esc_html( $t[1] ) . '</strong></div>';
		}
		$body .= '</div><p class="ss-note">DDoS floods need a CDN/host (e.g. Cloudflare) in front of the site; SiteShield rate limits only blunt small floods.</p>';
		self::card( 'Threat coverage', $body );
	}

	/* ---------------- Malware ---------------- */
	private static function screen_malware() {
		$scan = get_option( SiteShield_Scanner::RESULT );
		$state = get_option( SiteShield_Scanner::STATE );
		$findings = SiteShield_Scanner::open_findings();
		$info_notes = is_array( $scan ) ? SiteShield_Scanner::info_notes( $scan['findings'] ?? array() ) : array();
		$body = '';
		if ( is_array( $state ) && ! empty( $state['stage'] ) ) {
			$body .= '<p class="ss-note">Scan running in background chunks (stage: ' . esc_html( $state['stage'] ) . ', ' . esc_html( $state['checked'] ) . ' checked). Refresh in a minute.</p>';
		}
		$body .= '<p>Last scan: <strong>' . esc_html( is_array( $scan ) && ! empty( $scan['finished'] ) ? wp_date( 'Y-m-d H:i', $scan['finished'] ) . ' · ' . ( $scan['mode'] ?? 'full' ) . ' · ' . count( $findings ) . ' open finding(s) · ' . $scan['checked'] . ' items checked' : 'never' ) . '</strong></p>'
			. '<p>Full scan checks core checksums, plugin/theme code, wp-config/.htaccess, uploads, database (injected scripts, hidden links, spam pages, rogue-admin review) and content integrity. Quick scan skips plugin/theme code. Findings show severity + confidence; nothing is auto-deleted on a pattern alone.</p>'
			. self::action_form( 'run_scan', 'Run full scan', 'ss-btn ss-btn-primary', array( 'mode' => 'full' ) ) . ' '
			. self::action_form( 'run_scan', 'Run quick scan', 'ss-btn', array( 'mode' => 'quick' ) );
		$body .= '<h3 id="ss-findings">Scan findings' . ( $findings ? ' (' . count( $findings ) . ' to review)' : '' ) . '</h3>';
		if ( $findings ) { $body .= self::findings_html( $findings ); }
		elseif ( is_array( $scan ) ) { $body .= '<p class="ss-ok">No open findings in the last scan.</p>'; }
		else { $body .= '<p class="ss-empty">No scan yet — run one above.</p>'; }
		foreach ( $info_notes as $f ) {
			$body .= '<div class="ss-finding ss-finding-info"><div class="ss-finding-head"><span class="ss-sev ss-sev-info">Info</span> <strong>' . esc_html( $f['title'] ) . '</strong></div>'
				. '<p class="ss-finding-detail"><code>' . esc_html( $f['detail'] ?? '' ) . '</code></p>'
				. '<p>A check could not run, so this part is incomplete. It is not malware. <em>Info notes are not counted as issues.</em></p></div>';
		}
		self::card( 'Full / quick scan', $body, 'ss-scan' );

		// Quarantine with restore.
		$items = SiteShield_Scanner::quarantine_list();
		$body = '';
		if ( ! $items ) { $body .= '<p class="ss-empty">Quarantine is empty. Quarantined files land here and can be restored.</p>'; }
		foreach ( $items as $item ) {
			$body .= '<div class="ss-fixrow"><div><strong>' . esc_html( $item['original'] ) . '</strong><br><small>Quarantined ' . esc_html( SiteShield_Util::ago( $item['ts'] ) ) . ' by ' . esc_html( $item['by'] ) . ( $item['exists'] ? '' : ' · stored file missing on disk' ) . '</small></div><div>'
				. self::action_form( 'quarantine_restore', 'Restore', 'ss-btn ss-btn-primary', array( 'qid' => $item['id'] ), 'Restore this file to its original location?' ) . ' '
				. self::action_form( 'quarantine_delete', 'Delete permanently', 'ss-btn', array( 'qid' => $item['id'] ), 'Delete the quarantined file permanently?' )
				. '</div></div>';
		}
		self::card( 'Quarantine (reversible)', $body, 'ss-quarantine-files' );

		// Scan history.
		$history = (array) get_option( 'siteshield_scan_history', array() );
		$body = '<table class="ss-table"><thead><tr><th>Finished</th><th>Mode</th><th>Source</th><th>Checked</th><th>Findings</th></tr></thead><tbody>';
		if ( ! $history ) { $body .= '<tr><td colspan="5" class="ss-empty">No scan history yet.</td></tr>'; }
		foreach ( $history as $h ) {
			$body .= '<tr><td>' . esc_html( wp_date( 'Y-m-d H:i', $h['finished'] ) ) . '</td><td>' . esc_html( $h['mode'] ) . '</td><td>' . esc_html( $h['source'] ) . '</td><td>' . esc_html( $h['checked'] ) . '</td><td>' . esc_html( $h['findings'] . ( $h['info'] ? ' (+' . $h['info'] . ' info)' : '' ) ) . '</td></tr>';
		}
		$body .= '</tbody></table>';
		self::card( 'Scan history', $body, 'ss-scan-history' );

		self::settings_form_open( 'save_scanner' );
		$body = self::toggle_row( 'scan_on_upload', 'Scan on upload', 'Executable code in uploads is deleted and alerted.' )
			. self::toggle_row( 'scheduled_scan', 'Scheduled daily scan', 'Chunked background scan; never during a visitor page load.' )
			. self::toggle_row( 'content_monitor', 'Content integrity monitor', 'Homepage/key pages hashed; unexpected changes alert you.' );
		$pages = get_pages();
		$selected = (array) SiteShield_Settings::get( 'monitor_pages', array() );
		$body .= '<label>Extra pages to monitor<select name="monitor_pages[]" multiple size="5">';
		foreach ( $pages as $p ) { $body .= '<option value="' . esc_attr( $p->ID ) . '"' . selected( in_array( $p->ID, $selected ), true, false ) . '>' . esc_html( $p->post_title ) . '</option>'; }
		$body .= '</select></label><p><button class="ss-btn ss-btn-primary" type="submit">Save scanner settings</button></p>';
		self::card( 'Scanner settings', $body, 'ss-scanner-settings' );
		echo '</form>';
	}

	/* ---------------- Firewall ---------------- */
	private static function screen_firewall() {
		$s = SiteShield_Settings::all();
		self::settings_form_open( 'save_firewall' );
		$body = '<div class="ss-formgrid">'
			. '<label>Mode<select name="firewall_mode">' . self::options( array(
				'report' => 'Report-only (log "would have blocked")',
				'block' => 'Blocking',
				'strict' => 'Strict (blocking + extra probes)',
			), $s['firewall_mode'] ) . '</select></label>'
			. '<label>Login rate limit /5min/IP<input type="number" name="rate_login" min="5" value="' . esc_attr( $s['rate_login'] ) . '"></label>'
			. '<label>XML-RPC rate limit /5min/IP<input type="number" name="rate_xmlrpc" min="5" value="' . esc_attr( $s['rate_xmlrpc'] ) . '"></label>'
			. '<label>REST rate limit /5min/IP<input type="number" name="rate_rest" min="30" value="' . esc_attr( $s['rate_rest'] ) . '"></label>'
			. '<label>Search rate limit /5min/IP<input type="number" name="rate_search" min="5" value="' . esc_attr( $s['rate_search'] ?? 60 ) . '"></label>'
			. '<label>admin-ajax rate limit /5min/IP<input type="number" name="rate_ajax" min="10" value="' . esc_attr( $s['rate_ajax'] ?? 180 ) . '"></label>'
			. '<label>Attack-spike alert threshold (events/hour)<input type="number" name="spike_threshold" min="10" value="' . esc_attr( $s['spike_threshold'] ?? 100 ) . '"></label>'
			. '<label>IP allow list (one per line, CIDR ok — overrides everything)<textarea name="ip_allow" rows="4">' . esc_textarea( implode( "\n", (array) $s['ip_allow'] ) ) . '</textarea></label>'
			. '<label>IP block list (one per line, CIDR ok)<textarea name="ip_block" rows="4">' . esc_textarea( implode( "\n", (array) $s['ip_block'] ) ) . '</textarea></label>'
			. '<label>Custom rules (one regex per line, max 300 chars each)<textarea name="custom_rules" rows="4" placeholder="e\.g\. bad-path|evil-param">' . esc_textarea( implode( "\n", (array) ( $s['custom_rules'] ?? array() ) ) ) . '</textarea></label>'
			. '</div>'
			. self::toggle_row( 'firewall_patterns', 'Attack patterns', 'SQLi / XSS / traversal / RCE / LFI / SSRF / CSRF-style / upload probes, including capped JSON body inspection. Report-only logs; Blocking/Strict return 403.' )
			. self::toggle_row( 'trust_proxy_headers', 'Trust proxy/CDN IP headers', 'Only enable behind Cloudflare/a trusted proxy — spoofable otherwise.' )
			. '<p class="ss-note">Virtual patching and edge (pre-server) protection need the vulnerability index server / a CDN partner — not connected yet. This firewall is application-level.</p>'
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save firewall settings</button></p>';
		self::card( 'Firewall — rules, blocked requests, IP management', $body, 'ss-fw-rules' );
		echo '</form>';

		$blocked = SiteShield_Log::search( 'Blocked', 'firewall', '', 10 );
		$would = SiteShield_Log::search( 'Would have blocked', '', '', 10 );
		$body = '<h3>Recently blocked</h3>';
		if ( ! $blocked ) { $body .= '<p class="ss-empty">Nothing blocked yet' . ( SiteShield_Firewall::blocking() ? '.' : ' — firewall is in report-only mode.' ) . '</p>'; }
		foreach ( $blocked as $r ) { $body .= '<div class="ss-fixrow"><span>' . esc_html( $r->message ) . '</span><small>' . esc_html( SiteShield_Util::ago( $r->ts ) ) . '</small></div>'; }
		$body .= '<h3>Would have blocked (report-only)</h3>';
		if ( ! $would ) { $body .= '<p class="ss-empty">No would-have-blocked events.</p>'; }
		foreach ( $would as $r ) { $body .= '<div class="ss-fixrow"><span>' . esc_html( $r->message ) . '</span><small>' . esc_html( SiteShield_Util::ago( $r->ts ) ) . '</small></div>'; }
		self::card( 'Blocked requests', $body, 'ss-blocked', self::url( 'activity' ) . '&type=firewall' );

		// Country blocking (bulk).
		$countries = SiteShield_Util::countries();
		$rules = (array) $s['country_rules'];
		$own = SiteShield_Util::country();
		self::settings_form_open( 'country_add' );
		$body = '<p>Select any countries (Ctrl/Cmd-click for many), choose the rule, add in bulk. IP allow list overrides country rules. <strong>Country data source: ' . esc_html( $own ? 'detected (' . $own . ')' : 'not connected yet' ) . '</strong> — detection uses CDN headers (e.g. Cloudflare CF-IPCountry) or the <code>siteshield_country_code</code> provider filter; without a source, country is unknown and rules cannot match.</p>';
		if ( $own ) { $body .= '<p class="ss-note">Your detected country: <strong>' . esc_html( ( $countries[ $own ] ?? $own ) . ' (' . $own . ')' ) . '</strong>. Careful not to block yourself.</p>'; }
		$body .= '<div class="ss-formgrid"><label>Countries<select name="countries[]" multiple size="10">';
		foreach ( $countries as $code => $name ) { $body .= '<option value="' . esc_attr( $code ) . '">' . esc_html( $name . ' (' . $code . ')' ) . '</option>'; }
		$body .= '</select></label><label>Rule for selected<select name="country_mode">' . self::options( array( 'login' => 'Allow browsing, block login only', 'full' => 'Block browsing and login' ), 'login' ) . '</select></label></div>'
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Add selected countries</button></p>';
		self::card( 'Country blocking — add in bulk', $body, 'ss-country' );
		echo '</form>';
		if ( $rules ) {
			self::settings_form_open( 'country_bulk' );
			$body = '<table class="ss-table"><thead><tr><th></th><th>Country</th><th>Rule</th></tr></thead><tbody>';
			foreach ( $rules as $code => $mode ) {
				$body .= '<tr><td><input type="checkbox" name="codes[]" value="' . esc_attr( $code ) . '"></td><td>' . esc_html( ( $countries[ $code ] ?? $code ) . ' (' . $code . ')' ) . '</td><td>' . esc_html( 'full' === $mode ? 'Block browsing and login' : 'Allow browsing, block login' ) . '</td></tr>';
			}
			$body .= '</tbody></table><p><select name="bulk_mode">' . self::options( array( 'login' => 'Change to: allow browsing, block login', 'full' => 'Change to: block browsing and login', 'remove' => 'Remove selected' ), 'login' ) . '</select> <button class="ss-btn" type="submit">Apply to selected</button></p>';
			self::card( 'Country rules (' . count( $rules ) . ')', $body );
			echo '</form>';
		}
	}

	/* ---------------- Login ---------------- */
	private static function screen_login() {
		$s = SiteShield_Settings::all();
		$user = wp_get_current_user();
		$secret = get_user_meta( $user->ID, 'siteshield_2fa_secret', true );
		$pending = get_user_meta( $user->ID, 'siteshield_2fa_pending', true );

		self::settings_form_open( 'save_login' );
		$body = '<div class="ss-formgrid">'
			. '<label>Max failed attempts<input type="number" name="login_max_attempts" min="3" max="50" value="' . esc_attr( $s['login_max_attempts'] ) . '"></label>'
			. '<label>Lockout minutes<input type="number" name="login_lockout_mins" min="1" max="1440" value="' . esc_attr( $s['login_lockout_mins'] ) . '"></label>'
			. '<label>Session timeout (hours, 0 = default)<input type="number" name="session_timeout_hours" min="0" max="720" value="' . esc_attr( $s['session_timeout_hours'] ) . '"></label>'
			. '<label>XML-RPC<select name="xmlrpc_mode">' . self::options( array( 'on' => 'On', 'limit' => 'Rate-limited (recommended)', 'off' => 'Disabled' ), $s['xmlrpc_mode'] ) . '</select></label>'
			. '<label>Application passwords<select name="app_passwords">' . self::options( array( 'allow' => 'Allowed (WordPress default)', 'admins' => 'Administrators only', 'disable' => 'Disabled for everyone' ), $s['app_passwords'] ?? 'allow' ) . '</select></label>'
			. '</div>'
			. self::toggle_row( 'strong_passwords', 'Strong password policy', '12+ chars, upper/lower/number on password change.' )
			. self::toggle_row( 'honeypot_login', 'Honeypot + timing trap on login form', 'Hidden field and instant-submit trap; humans never see them.' )
			. self::toggle_row( 'honeypot_register', 'Honeypot on registration form', 'Same trap on sign-up.' )
			. self::toggle_row( 'captcha_after_failures', 'Maths check after failed logins', 'Simple addition question after 2 failures from an IP. No external service, no puzzles normally.' )
			. self::toggle_row( 'per_account_lockout', 'Per-account lockout', 'Locks the account itself after repeated failures, not just the IP.' )
			. self::toggle_row( 'disposable_email_block', 'Block disposable emails at registration', 'Temporary-mail domains cannot register.' )
			. self::toggle_row( 'block_enumeration', 'Block user enumeration', '?author= redirects home.' )
			. self::toggle_row( 'single_admin_session', 'Single admin session', 'New admin login signs out other admin sessions.' )
			. '<h3>Two-factor required for roles</h3>';
		foreach ( array( 'administrator', 'editor', 'author' ) as $role ) {
			$body .= '<label class="ss-check"><input type="checkbox" name="two_factor_roles[]" value="' . esc_attr( $role ) . '"' . checked( in_array( $role, (array) $s['two_factor_roles'], true ), true, false ) . '> ' . esc_html( ucfirst( $role ) ) . '</label> ';
		}
		$body .= '<p class="ss-note">Passkeys and breached-password checks need external services — not connected yet.</p>'
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save login settings</button></p>';
		self::card( 'Login Security — brute-force protection', $body, 'ss-login-protection' );
		echo '</form>';

		// Emergency recovery.
		$status = SiteShield_Recovery::status( $user->ID );
		$link = get_transient( 'ss_recovery_link_' . $user->ID );
		$body = '<p>If you ever lock yourself out, this single-use link (valid 24 hours) unlocks your account and signs you in. Only its hash is stored. Keep it somewhere safe — anyone with the link can sign in as you until it is used or expires.</p>';
		if ( $link ) {
			$body .= '<p class="ss-note">Your new recovery link (shown once, copy it now):<br><code class="ss-secret">' . esc_html( $link ) . '</code></p>';
			delete_transient( 'ss_recovery_link_' . $user->ID );
		}
		$body .= '<p>Status: <strong>' . esc_html( $status['active'] ? 'active link exists, expires ' . wp_date( 'Y-m-d H:i', $status['expires'] ) : 'no active link' ) . '</strong></p>'
			. self::action_form( 'recovery_generate', 'Generate my recovery link', 'ss-btn ss-btn-primary' ) . ' '
			. self::action_form( 'recovery_email', 'Email unlock link to admin address', 'ss-btn' ) . ' '
			. ( $status['active'] ? self::action_form( 'recovery_revoke', 'Revoke link', 'ss-btn' ) : '' )
			. '<p class="ss-note">Last resort if everything fails: rename <code>wp-content/plugins/siteshield</code> via FTP/host file manager to disable SiteShield.</p>';
		self::card( 'Emergency recovery — never locked out', $body, 'ss-recovery' );

		self::settings_form_open( 'save_custom_urls' );
		$body = '<div class="ss-formgrid">'
			. '<label>Custom login address (blank = wp-login.php)<span class="ss-urlprev">' . esc_html( home_url( '/' ) ) . '<input type="text" name="custom_login_slug" value="' . esc_attr( $s['custom_login_slug'] ) . '" placeholder="my-secret-login"></span></label>'
			. '<label>Custom registration address<span class="ss-urlprev">' . esc_html( home_url( '/' ) ) . '<input type="text" name="custom_register_slug" value="' . esc_attr( $s['custom_register_slug'] ) . '" placeholder="join-us"></span></label>'
			. '</div>'
			. self::toggle_row( 'allow_registration', 'Allow outsiders to register', 'Off = registration page disabled completely; admins can still add users manually.' )
			. '<p class="ss-note">Bookmark your new login URL before saving. Old wp-login.php visits go to the homepage. Honeypot stays active on the custom forms.</p>'
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save URLs</button></p>';
		self::card( 'Custom login & registration URLs', $body, 'ss-custom-urls' );
		echo '</form>';

		$body = '';
		if ( $secret ) {
			$body .= '<p class="ss-ok"><strong>2FA is ON for your account.</strong></p>' . self::action_form( 'disable_2fa', 'Disable my 2FA', 'ss-btn', array(), 'Disable two-factor authentication for your account?' );
		} elseif ( $pending ) {
			$body .= '<p>Add this secret to your authenticator app, then enter a code to confirm:</p><p><code class="ss-secret">' . esc_html( $pending ) . '</code></p><p><small>' . esc_html( SiteShield_Login::otpauth_url( $user, $pending ) ) . '</small></p>'
				. '<form method="post">' . wp_nonce_field( 'siteshield_action', '_ss_nonce', true, false ) . '<input type="hidden" name="ss_action" value="confirm_2fa"><label>6-digit code <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code"></label> <button class="ss-btn ss-btn-primary" type="submit">Confirm & enable</button></form>';
		} else {
			$body .= '<p>2FA is off for your account.</p>' . self::action_form( 'start_2fa', 'Set up 2FA for my account', 'ss-btn ss-btn-primary' );
		}
		self::card( 'Two-factor authentication (TOTP)', $body, 'ss-2fa' );

		// Sessions.
		$body = '<table class="ss-table"><thead><tr><th>User</th><th>Signed in</th><th>Expires</th><th>IP</th><th></th></tr></thead><tbody>';
		$admins = get_users( array( 'role' => 'administrator' ) );
		$any = false;
		foreach ( $admins as $a ) {
			foreach ( SiteShield_Login::sessions_for( $a->ID ) as $token => $sess ) {
				$any = true;
				$is_current = $a->ID === $user->ID && hash( 'sha256', wp_get_session_token() ) === $token;
				$body .= '<tr><td>' . esc_html( $a->user_login ) . ( $is_current ? ' <span class="ss-pill ss-pill-status">this device</span>' : '' ) . '</td>'
					. '<td>' . esc_html( ! empty( $sess['login'] ) ? wp_date( 'Y-m-d H:i', $sess['login'] ) : '—' ) . '</td>'
					. '<td>' . esc_html( ! empty( $sess['expiration'] ) ? wp_date( 'Y-m-d H:i', $sess['expiration'] ) : '—' ) . '</td>'
					. '<td>' . esc_html( $sess['ip'] ?? '—' ) . '</td><td>'
					. ( $is_current ? '' : self::action_form( 'session_revoke', 'Revoke', 'ss-btn ss-btn-small', array( 'user_id' => $a->ID, 'token' => $token ), 'Revoke this session?' ) )
					. '</td></tr>';
			}
		}
		if ( ! $any ) { $body .= '<tr><td colspan="5" class="ss-empty">No administrator sessions found.</td></tr>'; }
		$body .= '</tbody></table><p class="ss-note">Password changes automatically revoke other sessions.</p>';
		self::card( 'Administrator sessions', $body );

		// Users & roles (from 0.1.1 Users screen).
		$filter = isset( $_GET['filter'] ) ? sanitize_key( wp_unslash( $_GET['filter'] ) ) : 'all'; // phpcs:ignore
		$users = get_users( array( 'number' => 200 ) );
		$admin_count = count( array_filter( $users, static function ( $u ) { return in_array( 'administrator', (array) $u->roles, true ); } ) );
		$body = '';
		if ( $admin_count > 3 ) { $body .= '<p class="ss-note">⚠ ' . esc_html( $admin_count ) . ' administrators — keep this number small.</p>'; }
		$body .= '<p class="ss-filters">';
		foreach ( array( 'all' => 'All', 'admins' => 'Admins', 'no2fa' => 'No 2FA', 'inactive' => 'Inactive 90d+' ) as $k => $label ) {
			$body .= '<a class="ss-btn' . ( $filter === $k ? ' ss-btn-primary' : '' ) . '" href="' . esc_url( self::url( 'login' ) . '&filter=' . $k . '#ss-users' ) . '">' . esc_html( $label ) . '</a> ';
		}
		$body .= '</p><table class="ss-table"><thead><tr><th>User</th><th>Roles</th><th>2FA</th><th>Last login*</th><th>Actions</th></tr></thead><tbody>';
		foreach ( $users as $u ) {
			$has2fa = (bool) get_user_meta( $u->ID, 'siteshield_2fa_secret', true );
			$last = (int) get_user_meta( $u->ID, 'siteshield_last_login', true );
			$inactive = ! $last || $last < time() - 90 * DAY_IN_SECONDS;
			if ( 'admins' === $filter && ! in_array( 'administrator', (array) $u->roles, true ) ) { continue; }
			if ( 'no2fa' === $filter && $has2fa ) { continue; }
			if ( 'inactive' === $filter && ! $inactive ) { continue; }
			$body .= '<tr><td><strong>' . esc_html( $u->user_login ) . '</strong><br><small>' . esc_html( $u->user_email ) . '</small></td><td>' . esc_html( implode( ', ', (array) $u->roles ) ) . '</td><td>' . ( $has2fa ? '<span class="ss-ok">On</span>' : '<span class="ss-bad">Off</span>' ) . '</td><td>' . esc_html( $last ? SiteShield_Util::ago( $last ) : 'not recorded' ) . '</td><td>'
				. self::action_form( 'force_logout', 'Force logout', 'ss-btn ss-btn-small', array( 'user_id' => $u->ID ) ) . ' '
				. self::action_form( 'remind_2fa', 'Remind 2FA', 'ss-btn ss-btn-small', array( 'user_id' => $u->ID ) ) . ' '
				. ( get_current_user_id() !== $u->ID ? self::action_form( 'remove_user', 'Remove', 'ss-btn ss-btn-small', array( 'user_id' => $u->ID ), 'Remove this user? Their content will be reassigned to you.' ) : '' )
				. '</td></tr>';
		}
		$body .= '</tbody></table><p class="ss-note">*Last login is recorded by SiteShield from activation onward.</p>';
		self::card( 'Users & Roles', $body, 'ss-users' );

		$events = SiteShield_Log::search( '', 'login', '', 15 );
		$body = '';
		if ( ! $events ) { $body .= '<p class="ss-empty">No login activity yet.</p>'; }
		foreach ( $events as $r ) {
			$body .= '<div class="ss-alertrow">' . self::sev_pill( $r->severity ) . '<div>' . esc_html( $r->message ) . '<small>' . esc_html( SiteShield_Util::ago( $r->ts ) . ( $r->ip ? ' · ' . $r->ip : '' ) ) . '</small></div></div>';
		}
		self::card( 'Login activity', $body, 'ss-login-activity', self::url( 'activity' ) . '&type=login' );
	}

	/* ---------------- Bot Protection ---------------- */
	private static function screen_bot() {
		$s = SiteShield_Settings::all();
		$since = time() - 7 * DAY_IN_SECONDS;
		$bot7 = SiteShield_Log::count_since( array( 'bot' ), $since );
		$spam7 = SiteShield_Log::count_since( array( 'spam' ), $since );
		$blocked30 = SiteShield_Log::count_since( array( 'bot', 'firewall' ), time() - 30 * DAY_IN_SECONDS );
		$quarantined = count( SiteShield_Spam::quarantine() );
		echo '<div class="ss-grid ss-grid-3 ss-statrow">'
			. self::stat_card( 'dashicons-admin-users', 'Bot events, 7 days', number_format_i18n( $bot7 ), $bot7 ? 'Automated visits recorded on your site' : 'No bot events recorded yet', '<span class="ss-stat-note">Mostly harmless crawlers</span>', self::url( 'activity' ) . '&type=bot' )
			. self::stat_card( 'dashicons-dismiss', SiteShield_Firewall::blocking() ? 'Malicious bots blocked' : 'Malicious bots would-block', number_format_i18n( $blocked30 ), 'Last 30 days' . ( SiteShield_Firewall::blocking() ? '' : ' (report-only)' ), '<a class="ss-viewlink" href="' . esc_url( self::url( 'activity' ) . '&type=bot' ) . '">Breakdown →</a>' )
			. self::stat_card( 'dashicons-yes-alt', 'Verified search engines', 'Google · Bing', 'Allowed and protected', '<span class="ss-stat-note">Never blocked by mistake</span>' )
			. '</div>';
		// Chart + who is visiting (demo parity, real aggregates).
		$daily = SiteShield_Log::daily_counts( 7 );
		$max = 1; foreach ( $daily as $d ) { $max = max( $max, $d['bots'] + $d['spam'] ); }
		$chart = '<div class="ss-barchart" role="img" aria-label="Bot traffic by day, last 7 days">';
		foreach ( $daily as $d ) {
			$total = $d['bots'] + $d['spam'];
			$chart .= '<div class="ss-barcol" title="' . esc_attr( wp_date( 'M j', $d['day'] ) . ': ' . $d['bots'] . ' bot, ' . $d['spam'] . ' spam' ) . '">'
				. '<small class="ss-barval">' . esc_html( $total ) . '</small>'
				. '<div class="ss-barstack ss-barstack-teal" style="height:' . esc_attr( max( 3, (int) round( $total / $max * 100 ) ) ) . '%"><i class="ss-seg-bots" style="flex:' . esc_attr( max( 0, $d['bots'] ) ) . '"></i><i class="ss-seg-spam" style="flex:' . esc_attr( max( 0, $d['spam'] ) ) . '"></i></div>'
				. '<small>' . esc_html( wp_date( 'D', $d['day'] ) ) . '</small></div>';
		}
		$chart .= '</div><p class="ss-legend">Requests identified as automated · real log counts · <span class="ss-swatch ss-seg-bots"></span> Bots <span class="ss-swatch ss-seg-spam"></span> Spam</p>'
			. '<ul class="ss-ministats"><li><span>Spam events (7 days)</span><strong>' . esc_html( $spam7 ) . '</strong></li>'
			. '<li><span>Quarantined comments</span><strong>' . esc_html( $quarantined ) . '</strong></li></ul>'
			. '<p class="ss-note">Bot detection is server-side (user-agent rules + fake-crawler reverse-DNS verification + rate limits + honeypots). No JavaScript challenge is loaded for visitors — that keeps the site fast; a behavioural JS challenge would be opt-in only.</p>';
		$who = '<ul class="ss-who">'
			. '<li><span>Googlebot / Bingbot (verified list)</span><span class="ss-pill ss-pill-allowed">● Allowed</span></li>'
			. '<li><span>Monitoring &amp; uptime bots</span><span class="ss-pill ss-pill-allowed">● Allowed</span></li>'
			. '<li><span>Price scrapers &amp; bad bots (' . esc_html( count( (array) $s['bad_bots'] ) ) . ' patterns)</span><span class="ss-pill ss-pill-blocked">● ' . esc_html( SiteShield_Firewall::blocking() ? 'Blocked' : 'Would block' ) . '</span></li>'
			. '<li><span>Fake Googlebot (spoofed name)</span><span class="ss-pill ss-pill-status">' . esc_html( ! empty( $s['verify_crawlers'] ) ? '● Verified by IP' : 'Verification off' ) . '</span></li>'
			. '<li><span>Spam comments</span><span class="ss-pill ss-pill-blocked">● Quarantined (' . esc_html( $quarantined ) . ')</span></li></ul>'
			. '<p class="ss-empty">Classification from your real settings and log — good bots are never blocked by mistake.</p>';
		echo '<div class="ss-grid ss-grid-2">';
		self::card( 'Bot traffic by day', $chart, 'ss-bot-analytics', self::url( 'activity' ) . '&type=bot' );
		self::card( 'Who is visiting', $who );
		echo '</div>';

		self::settings_form_open( 'save_bot' );
		$body = '<div class="ss-formgrid">'
			. '<label>Bad-bot user-agents (one per line)<textarea name="bad_bots" rows="4">' . esc_textarea( implode( "\n", (array) $s['bad_bots'] ) ) . '</textarea></label>'
			. '<label>Good-bot allowlist (one per line)<textarea name="good_bots" rows="4">' . esc_textarea( implode( "\n", (array) $s['good_bots'] ) ) . '</textarea></label>'
			. '<label>Spam keywords (one per line)<textarea name="spam_keywords" rows="3">' . esc_textarea( implode( "\n", (array) $s['spam_keywords'] ) ) . '</textarea></label>'
			. '<label>Max links in a comment<input type="number" name="spam_max_links" min="0" max="20" value="' . esc_attr( $s['spam_max_links'] ) . '"></label>'
			. '<label>Submission rate limit /5min/IP<input type="number" name="rate_submit" min="1" value="' . esc_attr( $s['rate_submit'] ?? 10 ) . '"></label>'
			. '</div>'
			. self::toggle_row( 'verify_crawlers', 'Verify Googlebot/Bingbot (fake-crawler check)', 'Reverse-DNS + forward-confirm, cached per IP. Spoofed crawler user-agents are treated as bad bots.' )
			. self::toggle_row( 'scraping_protection', 'Scraping protection', 'Blocks obvious scraper user-agents (good bots allowed).' )
			. self::toggle_row( 'hotlink_protection', 'Hotlink protection', 'Blocks other sites embedding your images (when WordPress serves them).' )
			. self::toggle_row( 'honeypot_comment', 'Honeypot on comment form', 'Bots quarantined silently.' )
			. self::toggle_row( 'honeypot_contact', 'Honeypot for contact/enquiry forms', 'Via siteshield_form_spam_check filter for form plugins.' )
			. self::toggle_row( 'spam_filter', 'Content spam filter + quarantine', 'Keywords/link/disposable-email scoring; see quarantine below.' )
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save bot & spam settings</button></p>';
		self::card( 'Rate limits & spam settings', $body, 'ss-bot-settings' );
		echo '</form>';

		$quarantine = SiteShield_Spam::quarantine();
		$body = '';
		if ( ! $quarantine ) { $body .= '<p class="ss-empty">Quarantine is empty. Spam comments caught by honeypot/filter/rate limit land here.</p>'; }
		foreach ( $quarantine as $comment ) {
			$body .= '<div class="ss-fixrow"><div><strong>' . esc_html( $comment->comment_author ) . '</strong> <small>' . esc_html( $comment->comment_author_email . ' · ' . $comment->comment_author_IP ) . '</small><br>' . esc_html( wp_trim_words( $comment->comment_content, 25 ) ) . '</div><div>'
				. self::action_form( 'spam_approve', 'Approve', 'ss-btn', array( 'comment_id' => $comment->comment_ID ) ) . ' '
				. self::action_form( 'spam_delete', 'Delete', 'ss-btn', array( 'comment_id' => $comment->comment_ID ) ) . ' '
				. self::action_form( 'spam_block', 'Block sender IP', 'ss-btn', array( 'comment_id' => $comment->comment_ID ) )
				. '</div></div>';
		}
		self::card( 'Spam quarantine', $body, 'ss-quarantine' );
	}

	/* ---------------- Vulnerability ---------------- */
	private static function screen_vuln() {
		global $wp_version;
		$idx = SiteShield_Updates::index();
		$vulns = SiteShield_Updates::vulnerabilities();
		$outdated = SiteShield_Updates::outdated();
		$s = SiteShield_Settings::all();

		$body = '<p>WordPress <strong>' . esc_html( $wp_version ) . '</strong> · PHP <strong>' . esc_html( PHP_VERSION ) . '</strong></p><h3>Pending updates</h3>';
		if ( ! $outdated ) { $body .= '<p class="ss-ok">None reported by WordPress.</p>'; }
		foreach ( $outdated as $o ) { $body .= '<div class="ss-fixrow"><span>' . esc_html( $o['name'] ) . '</span><span>' . esc_html( $o['current'] . ' → ' . $o['new'] ) . '</span></div>'; }
		$body .= '<p><a class="ss-btn" href="' . esc_url( admin_url( 'update-core.php' ) ) . '">Open WordPress updates</a></p>';
		$abandoned = SiteShield_Updates::abandoned();
		$body .= '<h3>Possibly abandoned plugins (no update in 2+ years)</h3>';
		if ( null === $abandoned ) { $body .= '<p class="ss-note">Not checked yet — checking in the background (wordpress.org data, cached weekly). Refresh in a minute; this never slows the page down.</p>'; }
		elseif ( ! $abandoned ) { $body .= '<p class="ss-ok">None detected (wordpress.org data, cached weekly).</p>'; }
		foreach ( (array) $abandoned as $a ) { $body .= '<div class="ss-fixrow"><span>' . esc_html( $a['name'] ) . '</span><span>last updated ' . esc_html( $a['last_updated'] ) . '</span></div>'; }
		self::card( 'Updates — core, plugins, themes', $body, 'ss-updates' );

		if ( empty( $idx['synced'] ) ) {
			$body = '<p class="ss-note"><strong>Vulnerability data: not connected yet.</strong> SiteShield knows what you have installed and what is outdated, but cannot yet warn which exact versions have known security holes. Connect your index server below (it syncs Wordfence Intelligence server-side; the API key never goes in the plugin). Until then this section honestly shows “not checked yet”, not fake results.</p>';
		} else {
			$body = '<p>Vulnerability data source: <strong>' . esc_html( $idx['source'] ?? 'index server' ) . '</strong> · records: <strong>' . esc_html( count( (array) ( $idx['records'] ?? array() ) ) ) . '</strong> · last sync: <strong>' . esc_html( SiteShield_Util::ago( $idx['synced'] ) ) . '</strong></p>';
			if ( $idx['synced'] < time() - 3 * DAY_IN_SECONDS ) {
				$body .= '<p class="ss-note">⚠ Vulnerability data is stale. Matching below may miss known flaws — sync now.</p>';
			}
		}
		if ( ! empty( $idx['synced'] ) && ! $vulns ) { $body .= '<p class="ss-ok">No installed item matches a known vulnerability in the current data.</p>'; }
		foreach ( $vulns as $v ) {
			$meta = array_filter( array(
				$v['title'] ?? 'Known vulnerability',
				! empty( $v['type'] ) ? 'Type: ' . $v['type'] : '',
				! empty( $v['cve'] ) ? $v['cve'] : '',
				! empty( $v['cvss'] ) ? 'CVSS ' . $v['cvss'] : '',
				! empty( $v['severity'] ) ? 'Severity: ' . $v['severity'] : '',
				! empty( $v['disclosed'] ) ? 'Disclosed: ' . $v['disclosed'] : '',
				! empty( $v['exploited'] ) ? 'KNOWN EXPLOITED' : '',
				! empty( $v['fixed_in'] ) ? 'Fixed in ' . $v['fixed_in'] . ' — update now' : 'No fix yet — consider disabling it',
			) );
			$body .= '<div class="ss-fixrow"><div><strong>' . esc_html( ( $v['installed_name'] ?? $v['slug'] ) . ' ' . ( $v['installed_version'] ?? '' ) ) . '</strong><br><small>' . esc_html( implode( ' · ', $meta ) ) . '</small></div></div>';
		}
		$body .= '<p class="ss-note">Attribution: vulnerability data © Defiant, Inc. (Wordfence Intelligence); CVE data via MITRE. Backup source: WPVulnerability (CC0). Your plugin list is matched locally and never sent out. New matches after a sync trigger an alert.</p>'
			. self::action_form( 'sync_index', 'Sync vulnerability data now', 'ss-btn' );
		self::card( 'Known vulnerabilities', $body, 'ss-known-vulns' );

		$history = (array) get_option( 'siteshield_vuln_history', array() );
		if ( $history ) {
			$body = '<table class="ss-table"><thead><tr><th>Synced</th><th>Records</th><th>Matches on your site</th><th>New</th></tr></thead><tbody>';
			foreach ( $history as $h ) {
				$body .= '<tr><td>' . esc_html( wp_date( 'Y-m-d H:i', $h['synced'] ) ) . '</td><td>' . esc_html( $h['records'] ) . '</td><td>' . esc_html( $h['matches'] ) . '</td><td>' . esc_html( $h['new'] ) . '</td></tr>';
			}
			$body .= '</tbody></table>';
			self::card( 'Vulnerability sync history', $body );
		}

		self::settings_form_open( 'save_updates' );
		$body = '<div class="ss-formgrid"><label>Auto-update core<select name="auto_update_core">' . self::options( array( 'off' => 'Off', 'minor' => 'Minor/security only', 'all' => 'All' ), $s['auto_update_core'] ) . '</select></label>'
			. '<label>Vulnerability index URL (your server)<input type="url" name="vuln_index_url" value="' . esc_attr( $s['vuln_index_url'] ) . '" placeholder="https://your-server.example/vuln-index.json"></label></div>'
			. self::toggle_row( 'auto_update_plugins', 'Auto-update plugins', 'Applies to all plugins.' )
			. self::toggle_row( 'auto_update_themes', 'Auto-update themes', 'Applies to all themes.' )
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save update settings</button></p>';
		self::card( 'Update settings', $body );
		echo '</form>';

		$body = '';
		foreach ( SiteShield_Updates::inventory() as $item ) {
			$body .= '<div class="ss-fixrow"><span>' . esc_html( $item['name'] ) . ' <small>(' . esc_html( $item['type'] . '/' . $item['slug'] . ( isset( $item['active'] ) ? ( $item['active'] ? ', active' : ', inactive' ) : '' ) ) . ')</small></span><strong>' . esc_html( $item['version'] ) . '</strong></div>';
		}
		self::card( 'Installed inventory', $body, 'ss-inventory' );
	}

	/* ---------------- File Integrity ---------------- */
	private static function screen_integrity() {
		$baseline = SiteShield_Integrity::baseline();
		$changes = SiteShield_Integrity::changes();
		$state = get_option( 'siteshield_baseline_state' );
		$body = '';
		if ( is_array( $state ) ) { $body .= '<p class="ss-note">Baseline building in background chunks (' . esc_html( $state['offset'] ) . ' files hashed). Refresh in a minute.</p>'; }
		$body .= '<p>Baseline: <strong>' . esc_html( $baseline ? count( $baseline['hashes'] ) . ' plugin/theme/wp-config/.htaccess files, built ' . SiteShield_Util::ago( $baseline['built'] ) . ' (' . $baseline['source'] . ')' : 'not built yet' ) . '</strong></p>'
			. '<p>The baseline refreshes automatically after plugin/theme/core updates, so expected changes do not alert. Unexplained changes show previous vs current hash.</p>'
			. self::action_form( 'baseline_build', $baseline ? 'Rebuild baseline (approve current files)' : 'Build baseline now', 'ss-btn ss-btn-primary' ) . ' '
			. ( $baseline ? self::action_form( 'baseline_check', 'Check files now', 'ss-btn' ) : '' );
		if ( $baseline ) {
			$body .= '<h3>File changes' . ( $changes ? ' (' . count( $changes ) . ' to review)' : '' ) . '</h3>';
			if ( ! $changes ) { $body .= '<p class="ss-ok">No unexplained changes at last check.</p>'; }
			foreach ( array_slice( $changes, 0, 50 ) as $c ) {
				$body .= '<div class="ss-fixrow"><div><strong>' . esc_html( ucfirst( $c['type'] ) . ': ' . $c['file'] ) . '</strong><br><small>Hash ' . esc_html( ( $c['before'] ?: '—' ) . ' → ' . ( $c['after'] ?: '—' ) ) . '</small></div></div>';
			}
			if ( count( $changes ) > 50 ) { $body .= '<p class="ss-note">Showing first 50 of ' . esc_html( count( $changes ) ) . '.</p>'; }
		}
		self::card( 'File Integrity — baseline, comparison, restoration', $body, 'ss-baseline' );

		$history = (array) get_option( 'siteshield_file_history', array() );
		if ( $history ) {
			$body = '';
			foreach ( $history as $h ) {
				$body .= '<div class="ss-fixrow"><span>' . esc_html( wp_date( 'Y-m-d H:i', $h['ts'] ) . ' — ' . $h['count'] . ' change(s): ' . implode( ', ', (array) $h['sample'] ) ) . '</span></div>';
			}
			self::card( 'File change history', $body, 'ss-file-history' );
		}

		// Content integrity / defacement (preserved from 0.1.1).
		$content_changes = get_option( 'siteshield_content_changes', array() );
		$body = '';
		if ( ! $content_changes ) {
			$body .= '<p class="ss-empty">No unexpected content changes. Baseline covers: ' . esc_html( implode( ', ', array_map( static function ( $id ) { return get_the_title( $id ) . ' (#' . $id . ')'; }, SiteShield_Scanner::monitored_posts() ) ) ) . '.</p>';
		}
		foreach ( (array) $content_changes as $ch ) {
			$body .= '<div class="ss-fixrow"><div><strong>Changed: ' . esc_html( $ch['title'] ) . '</strong><br><small>Modified ' . esc_html( $ch['modified'] ) . '</small></div><div>'
				. self::action_form( 'content_approve', 'This was me — approve', 'ss-btn', array( 'post_id' => $ch['post_id'] ) ) . ' '
				. self::action_form( 'content_restore', 'Restore previous version', 'ss-btn ss-btn-primary', array( 'post_id' => $ch['post_id'] ), 'Restore the previous revision?' )
				. '</div></div>';
		}
		$body .= self::action_form( 'content_check', 'Check content now', 'ss-btn' );
		$seo = SiteShield_Audit::seo_baseline( false );
		$body .= '<h3>SEO baseline (title, tagline, canonical)</h3>';
		if ( $seo['changes'] ) {
			foreach ( $seo['changes'] as $c ) { $body .= '<p class="ss-note">Changed: ' . esc_html( $c ) . '</p>'; }
		} else {
			$body .= '<p class="ss-ok">Site title/tagline/canonical match the baseline. Published posts+pages: ' . esc_html( $seo['current']['sitemap_posts'] ?? $seo['baseline']['sitemap_posts'] ) . '.</p>';
		}
		$body .= self::action_form( 'seo_baseline_set', 'Approve current SEO baseline', 'ss-btn' )
			. '<p class="ss-note">Hidden-link and spam-page checks run in the malware scan. Blacklist/Safe Browsing checks need an external service — not connected yet.</p>';
		self::card( 'Defacement / content integrity', $body, 'ss-defacement' );
	}

	/* ---------------- Database ---------------- */
	private static function screen_database() {
		$findings = array_filter( SiteShield_Scanner::open_findings(), static function ( $f ) {
			return in_array( $f['kind'] ?? '', array( 'db_script', 'db_redirect', 'hidden_link', 'spam_page', 'rogue_admin' ), true );
		} );
		$body = '<p>Database checks are <strong>monitoring only</strong> — SiteShield never blocks arbitrary database queries (that breaks plugins). Suspicious records from the last scan:</p>';
		if ( ! $findings ) { $body .= '<p class="ss-ok">No suspicious database records in the last scan (or no scan yet).</p>'; }
		else { $body .= self::findings_html( array_values( $findings ) ); }
		$body .= self::action_form( 'run_scan', 'Run scan now', 'ss-btn ss-btn-primary', array( 'mode' => 'quick' ) );
		self::card( 'Database Security — scan & suspicious records', $body, 'ss-db-scan' );

		$body = '<table class="ss-table"><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>';
		foreach ( SiteShield_Audit::db_audit() as $row ) {
			$body .= '<tr><td><strong>' . esc_html( $row['label'] ) . '</strong></td><td>' . ( 'ok' === $row['status'] ? '<span class="ss-ok">OK</span>' : '<span class="ss-warn">Review</span>' ) . '</td><td>' . esc_html( $row['detail'] ) . '</td></tr>';
		}
		$body .= '</tbody></table><p class="ss-note">Database backup/restore is handled by your backup plugin (see Backups) — SiteShield does not replace it.</p>';
		self::card( 'Database audit', $body, 'ss-db-audit' );
	}

	/* ---------------- Hardening ---------------- */
	private static function screen_hardening() {
		$score = SiteShield_Score::compute();
		$body = '<p>Score <strong>' . esc_html( $score['score'] . '/100 (' . $score['band'] . ')' ) . '</strong> · ' . esc_html( $score['open'] ) . ' open fix(es) · ' . esc_html( $score['unavailable'] ) . ' points not checked yet. <a href="' . esc_url( self::url( 'reports', 'ss-score-breakdown' ) ) . '">Full score breakdown →</a></p>';
		foreach ( SiteShield_Checks::all() as $c ) {
			$body .= '<div class="ss-fixrow"><div><span class="ss-status ' . ( $c['pass'] ? 'ss-ok' : 'ss-bad' ) . '">' . ( $c['pass'] ? 'PASS' : 'FIX' ) . '</span> <strong>' . esc_html( $c['label'] ) . '</strong><br><small>' . esc_html( $c['detail'] ) . '</small></div>';
			if ( ! $c['pass'] && $c['fix'] ) { $body .= self::action_form( 'fix', 'Fix now', 'ss-btn ss-btn-primary', array( 'fix_id' => $c['fix'] ) ); }
			$body .= '</div>';
		}
		self::card( 'Hardening — security configuration & recommendations', $body, 'ss-hardening-checks' );

		$body = '<table class="ss-table"><thead><tr><th>Item</th><th>Current</th><th>Recommended</th><th>Owner</th><th>Status</th></tr></thead><tbody>';
		foreach ( SiteShield_Hardening::permissions() as $p ) {
			$body .= '<tr><td>' . esc_html( $p['name'] ) . '</td><td>' . esc_html( $p['exists'] ? $p['current'] : 'missing' ) . '</td><td>' . esc_html( $p['recommended'] ) . '</td><td>' . esc_html( $p['owner'] ?: '—' ) . '</td><td>' . ( $p['too_open'] ? '<strong class="ss-bad">Too open</strong>' : '<span class="ss-ok">OK</span>' ) . '</td></tr>';
		}
		$body .= '</tbody></table>'
			. '<p>Web-server user: <strong>' . esc_html( SiteShield_Hardening::web_user() ) . '</strong>. If Fix now cannot change a file, it will say exactly which items failed and why — then set wp-config.php to 600, .htaccess to 644, folders to 755 in your host File Manager/cPanel/FTP.</p>'
			. self::action_form( 'fix', 'Fix permissions now', 'ss-btn ss-btn-primary', array( 'fix_id' => 'permissions' ) );
		self::card( 'Permission checker (current vs recommended)', $body, 'ss-permissions' );

		$salts = SiteShield_Hardening::salts_check();
		$debug_log = SiteShield_Hardening::debug_log();
		$cookies = SiteShield_Hardening::secure_cookies_check();
		$body = '<ul class="ss-ministats">'
			. '<li><span>Security salts/keys</span><strong>' . esc_html( $salts['ok'] ? 'Strong' : 'Weak: ' . implode( ', ', $salts['weak'] ) ) . '</strong></li>'
			. '<li><span>debug.log</span><strong>' . esc_html( $debug_log['found'] ? 'Present: ' . $debug_log['path'] . ' (' . size_format( $debug_log['size'] ) . ') — delete it and turn WP_DEBUG off' : 'Not found' ) . '</strong></li>'
			. '<li><span>Secure cookies</span><strong>' . esc_html( $cookies['note'] ) . '</strong></li>'
			. '<li><span>Exposed files</span><strong>' . esc_html( SiteShield_Hardening::exposed_paths() ? implode( ', ', SiteShield_Hardening::exposed_paths() ) : 'None found in site root' ) . '</strong></li></ul>'
			. '<p class="ss-note">Salt values are never shown or sent anywhere. Rotate them in Incident Response if you suspect a compromise (everyone must log in again).</p>';
		self::card( 'Salts, debug log & cookies', $body );

		self::settings_form_open( 'save_hardening' );
		$body = self::toggle_row( 'disable_file_editor', 'Disable theme/plugin file editor', 'Blocks code editing from wp-admin.' )
			. self::toggle_row( 'security_headers', 'Security headers', 'nosniff, frame protection, referrer, permissions, HSTS on HTTPS.' )
			. self::toggle_row( 'csp_report_only', 'Content-Security-Policy (report-only)', 'Staged CSP: reports violations without blocking anything, so it cannot break your site. Enforcing CSP comes only after a clean report period.' )
			. self::toggle_row( 'restrict_uploads', 'Restrict uploads by file type', 'Blocks executable/HTML/SVG uploads; scan-on-upload also checks content.' )
			. self::toggle_row( 'rest_user_restrict', 'Restrict REST user list', 'Hides /wp/v2/users from visitors.' )
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save hardening settings</button></p>';
		self::card( 'Hardening settings', $body, 'ss-hardening-settings' );
		echo '</form>';
	}

	/* ---------------- Activity ---------------- */
	private static function screen_activity() {
		$q = isset( $_GET['q'] ) ? sanitize_text_field( wp_unslash( $_GET['q'] ) ) : ''; // phpcs:ignore
		$type = isset( $_GET['type'] ) ? sanitize_key( wp_unslash( $_GET['type'] ) ) : ''; // phpcs:ignore
		$severity = isset( $_GET['severity'] ) ? sanitize_key( wp_unslash( $_GET['severity'] ) ) : ''; // phpcs:ignore
		$body = '<form method="get" class="ss-search"><input type="hidden" name="page" value="siteshield"><input type="hidden" name="tab" value="activity">'
			. '<input type="search" name="q" value="' . esc_attr( $q ) . '" placeholder="Search events…">'
			. '<select name="type"><option value="">All types</option>' . self::options( array_combine(
				array( 'login', 'firewall', 'bot', 'country', 'spam', 'scan', 'user', 'content', 'incident', 'alert', 'uptime', 'system' ),
				array( 'Login', 'Firewall', 'Bot', 'Country', 'Spam', 'Scan', 'User', 'Content', 'Incident', 'Alert', 'Uptime', 'System' )
			), $type ) . '</select>'
			. '<select name="severity"><option value="">All severities</option>' . self::options( array( 'info' => 'Low', 'warn' => 'Medium', 'alert' => 'High' ), $severity ) . '</select>'
			. '<button class="ss-btn ss-btn-primary" type="submit">Search</button></form>';
		$total = SiteShield_Log::search_count( $q, $type, $severity );
		$rows = SiteShield_Log::search( $q, $type, $severity, 100 );
		$body .= '<p>' . esc_html( $total ) . ' matching event(s)' . ( $total > 100 ? ' (showing latest 100)' : '' ) . ' · ' . esc_html( SiteShield_Log::rows() ) . ' rows total, auto-pruned after ' . esc_html( SiteShield_Settings::get( 'log_retention_days', 90 ) ) . ' days.</p>'
			. self::action_form( 'export_log', 'Export filtered log (CSV)', 'ss-btn', array( 'q' => $q, 'type' => $type, 'severity' => $severity ) );
		if ( ! $rows ) { $body .= '<p class="ss-empty">No events match. Try clearing the search.</p>'; }
		$body .= '<table class="ss-table"><thead><tr><th>When</th><th>Severity</th><th>Type</th><th>Event</th><th>IP</th><th>Country</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			list( $link_url, $link_label ) = self::log_link( $r );
			$body .= '<tr><td>' . esc_html( wp_date( 'Y-m-d H:i', $r->ts ) ) . '</td><td>' . self::sev_pill( $r->severity ) . '</td><td>' . esc_html( $r->type ) . '</td>'
				. '<td><a class="ss-loglink" href="' . esc_url( $link_url ) . '">' . esc_html( $r->message ) . ' <span class="ss-viewlink">' . esc_html( $link_label ) . '</span></a></td>'
				. '<td>' . esc_html( $r->ip ) . '</td><td>' . esc_html( $r->country ?: '—' ) . '</td></tr>';
		}
		$body .= '</tbody></table>';
		self::card( 'Activity Logs — user activities & security events', $body, 'ss-activity-log' );
	}

	/* ---------------- Backups ---------------- */
	private static function screen_backups() {
		$backup = SiteShield_Alerts::backup_status();
		$body = '<p>Backup plugin: <strong>' . esc_html( $backup['found'] ? $backup['plugin'] . ' (active)' : 'none detected' ) . '</strong></p>'
			. '<p>' . esc_html( $backup['note'] ) . '</p>'
			. '<table class="ss-table"><tbody>'
			. '<tr><td>Schedule</td><td>' . esc_html( $backup['found'] ? 'Managed in ' . $backup['plugin'] . ' — SiteShield cannot read its schedule.' : 'Not connected yet — install a backup plugin and schedule daily backups.' ) . '</td></tr>'
			. '<tr><td>Storage</td><td>Not checked yet — keep backups off-site (not only on this server) and encrypted where possible.</td></tr>'
			. '<tr><td>Restore</td><td>' . esc_html( $backup['found'] ? 'Restore from ' . $backup['plugin'] . '. Test a restore on staging before you need it.' : 'No restore available until a backup plugin is installed.' ) . '</td></tr>'
			. '</tbody></table>'
			. '<p class="ss-note">SiteShield detects/integrates backups first; building a backup product (cloud storage, one-click restore) is a later, separate decision. A backup you have never tested is a hope, not a backup.</p>';
		self::card( 'Backups — schedule, storage, restore', $body, 'ss-backup-status' );
	}

	/* ---------------- Incident ---------------- */
	private static function screen_incident() {
		$state = SiteShield_Audit::incident_state();
		$steps = SiteShield_Audit::incident_steps();
		$body = '<p>Guided recovery, step by step. SiteShield never promises automatic removal of every infection — you stay in control, with quarantine/backup/restore at each step.</p><ol class="ss-checklist">';
		foreach ( $steps as $key => $label ) {
			$done = ! empty( $state[ $key ]['done'] );
			$body .= '<li class="' . ( $done ? 'done' : '' ) . '"><div><strong>' . esc_html( $label ) . '</strong>'
				. ( $done ? '<br><small>Done ' . esc_html( wp_date( 'Y-m-d H:i', $state[ $key ]['ts'] ) . ' by ' . $state[ $key ]['by'] . ( $state[ $key ]['note'] ? ' — ' . $state[ $key ]['note'] : '' ) ) . '</small>' : '' )
				. '</div><div>'
				. '<form method="post" class="ss-inline">' . wp_nonce_field( 'siteshield_action', '_ss_nonce', true, false )
				. '<input type="hidden" name="ss_action" value="incident_step"><input type="hidden" name="step" value="' . esc_attr( $key ) . '">'
				. '<input type="hidden" name="done" value="' . ( $done ? '0' : '1' ) . '">'
				. ( $done ? '' : '<input type="text" name="note" placeholder="Note (optional)" class="ss-note-input"> ' )
				. '<button type="submit" class="ss-btn' . ( $done ? '' : ' ss-btn-primary' ) . '">' . ( $done ? 'Reopen' : 'Mark done' ) . '</button></form>'
				. '</div></li>';
		}
		$body .= '</ol>'
			. self::action_form( 'incident_export', 'Export incident report', 'ss-btn ss-btn-primary' ) . ' '
			. self::action_form( 'incident_reset', 'Reset checklist', 'ss-btn', array(), 'Reset the incident checklist?' );
		self::card( 'Incident Response — guided cleanup & recovery', $body, 'ss-incident-checklist' );

		$body = '<p>Strong actions for a confirmed compromise. Each asks for confirmation and is logged + alerted.</p>'
			. '<div class="ss-fixrow"><div><strong>Rotate security salts</strong><br><small>Invalidates every login session. wp-config backup kept in quarantine folder.</small></div>'
			. self::action_form( 'rotate_salts', 'Rotate salts', 'ss-btn', array(), 'Rotate salts? Everyone (including you) must log in again.' ) . '</div>'
			. '<div class="ss-fixrow"><div><strong>Force logout everyone</strong><br><small>Signs out all users; your current session is kept.</small></div>'
			. self::action_form( 'force_logout_all', 'Force logout all', 'ss-btn', array(), 'Sign out every user?' ) . '</div>'
			. '<div class="ss-fixrow"><div><strong>Reset administrator passwords</strong><br><small>Emails a reset link to every administrator.</small></div>'
			. self::action_form( 'reset_admin_passwords', 'Send reset links', 'ss-btn', array(), 'Email password reset links to all administrators?' ) . '</div>'
			. '<div class="ss-fixrow"><div><strong>Emergency recovery link</strong><br><small>Single-use unlock if you are locked out.</small></div>'
			. '<a class="ss-btn" href="' . esc_url( self::url( 'login', 'ss-recovery' ) ) . '">Open recovery →</a></div>';
		self::card( 'Recovery actions', $body, 'ss-recovery-actions' );
	}

	/* ---------------- SSL & DNS ---------------- */
	private static function screen_ssl() {
		$ssl = SiteShield_Audit::ssl_info();
		$dns = SiteShield_Audit::dns_info();
		$mixed = SiteShield_Audit::mixed_content();
		$cookies = SiteShield_Hardening::secure_cookies_check();
		$days = $ssl['valid_to'] ? (int) floor( ( $ssl['valid_to'] - time() ) / DAY_IN_SECONDS ) : null;
		$body = '<ul class="ss-ministats">'
			. '<li><span>HTTPS</span><strong>' . esc_html( $ssl['https'] ? 'On' : 'Off — install an SSL certificate' ) . '</strong></li>'
			. '<li><span>Certificate expires</span><strong>' . esc_html( null !== $days ? wp_date( 'Y-m-d', $ssl['valid_to'] ) . ' (' . $days . ' days)' : 'Not checked yet' ) . '</strong></li>'
			. '<li><span>Issuer</span><strong>' . esc_html( $ssl['issuer'] ?: '—' ) . '</strong></li>'
			. '<li><span>HSTS</span><strong>' . esc_html( $ssl['https'] && SiteShield_Settings::get( 'security_headers' ) ? 'Sent on HTTPS' : 'Not sent' ) . '</strong></li>'
			. '<li><span>Secure cookies</span><strong>' . esc_html( $cookies['note'] ) . '</strong></li></ul>'
			. ( $ssl['error'] ? '<p class="ss-note">' . esc_html( $ssl['error'] ) . '</p>' : '' )
			. '<p>Checked ' . esc_html( SiteShield_Util::ago( $ssl['checked'] ) ) . ' (cached daily).</p>'
			. self::action_form( 'ssl_check', 'Re-check certificate now', 'ss-btn ss-btn-primary' );
		self::card( 'SSL certificate & HTTPS', $body, 'ss-ssl-cert' );

		$body = '';
		if ( ! $mixed ) { $body .= '<p class="ss-ok">No mixed-content (http:// links to your own host) found in published posts/pages.</p>'; }
		foreach ( $mixed as $row ) {
			$body .= '<div class="ss-fixrow"><span>' . esc_html( $row->post_title . ' (#' . $row->ID . ')' ) . '</span><a class="ss-btn" href="' . esc_url( get_edit_post_link( $row->ID ) ) . '">Edit</a></div>';
		}
		self::card( 'Mixed content', $body, 'ss-mixed' );

		$body = '<ul class="ss-ministats">'
			. '<li><span>SPF record</span><strong>' . esc_html( $dns['spf'] ? 'Present' : 'Missing — add one to reduce email spoofing' ) . '</strong></li>'
			. '<li><span>DMARC record</span><strong>' . esc_html( $dns['dmarc'] ? 'Present' : 'Missing — add _dmarc TXT record' ) . '</strong></li></ul>'
			. '<table class="ss-table"><thead><tr><th>Type</th><th>Host</th><th>Value</th><th>TTL</th></tr></thead><tbody>';
		if ( ! $dns['records'] ) { $body .= '<tr><td colspan="4" class="ss-empty">No DNS records returned (local/test site?). Checked ' . esc_html( SiteShield_Util::ago( $dns['checked'] ) ) . '.</td></tr>'; }
		foreach ( array_slice( $dns['records'], 0, 30 ) as $r ) {
			$value = $r['ip'] ?? $r['ipv6'] ?? $r['target'] ?? $r['txt'] ?? '';
			$body .= '<tr><td>' . esc_html( $r['type'] ?? '' ) . '</td><td>' . esc_html( $r['host'] ?? '' ) . '</td><td>' . esc_html( $value ) . '</td><td>' . esc_html( $r['ttl'] ?? '' ) . '</td></tr>';
		}
		$body .= '</tbody></table><p>Checked ' . esc_html( SiteShield_Util::ago( $dns['checked'] ) ) . ' (cached daily). DNSSEC/external exposure checks belong on the server side — not connected yet.</p>'
			. self::action_form( 'dns_check', 'Re-check DNS now', 'ss-btn ss-btn-primary' );
		self::card( 'DNS audit', $body, 'ss-dns' );
	}

	/* ---------------- WooCommerce (Phase 2) ---------------- */
	private static function screen_woo() {
		if ( ! function_exists( 'is_plugin_active' ) ) { require_once ABSPATH . 'wp-admin/includes/plugin.php'; }
		$woo_active = is_plugin_active( 'woocommerce/woocommerce.php' );
		$body = '<p class="ss-note"><strong>Phase 2 — not built yet.</strong> WooCommerce protection is planned after general WordPress security (your decision, 23 Dec 2026). Nothing here interferes with checkout, payment callbacks, or sessions.</p>'
			. '<p>WooCommerce on this site: <strong>' . esc_html( $woo_active ? 'active — general SiteShield protections (login, firewall, malware, hardening) already apply to the store.' : 'not active' ) . '</strong></p>'
			. '<h3>Planned Phase 2 scope</h3><ul>'
			. '<li>Checkout guard: card-testing velocity rules, checkout rate limiting, CAPTCHA after failures</li>'
			. '<li>Fake-order / COD abuse signals, coupon abuse limits, suspicious-order flags</li>'
			. '<li>Payment page & checkout script integrity, gateway configuration change alerts</li>'
			. '<li>Customer account protection, storefront malware/SEO checks</li>'
			. '<li>Multi-Vendor Guard: vendor account, upload and payout-detail change protection</li></ul>'
			. '<p>Report-only first, payment-callback allowlist, never block a legitimate payment.</p>';
		self::card( 'WooCommerce — store protection (Phase 2)', $body, 'ss-woo-plan' );
	}

	/* ---------------- Reports ---------------- */
	private static function screen_reports() {
		$score = SiteShield_Score::compute();
		$body = '<p>Score <strong>' . esc_html( $score['score'] . '/100 (' . $score['band'] . ')' ) . '</strong> — earned ' . esc_html( $score['earned'] ) . ' of ' . esc_html( $score['available'] ) . ' checked points'
			. ( $score['unavailable'] ? '; <strong>' . esc_html( $score['unavailable'] . ' points not checked yet' ) . '</strong> (excluded from the score, never counted as a pass)' : '' )
			. ( $score['capped'] ? '; <strong>capped below Good</strong> because critical findings are open' : '' ) . '.</p>';
		foreach ( $score['categories'] as $cat ) {
			$body .= '<h3>' . esc_html( $cat['label'] . ' — ' . $cat['earned'] . '/' . $cat['available'] . ' (weight ' . $cat['weight'] . ')' . ( $cat['unavailable'] ? ' · ' . $cat['unavailable'] . ' not checked yet' : '' ) ) . '</h3>';
			foreach ( $cat['checks'] as $c ) {
				$body .= '<div class="ss-fixrow"><div>' . self::status_word( $c['status'] ) . ' <strong>' . esc_html( $c['label'] ) . '</strong> <span class="ss-pts">' . esc_html( $c['earned'] . '/' . $c['points'] . ' pts' ) . '</span><br><small>' . esc_html( $c['detail'] ) . '</small></div>';
				if ( 'fail' === $c['status'] && $c['fix'] ) { $body .= self::action_form( 'fix', 'Fix now', 'ss-btn ss-btn-primary', array( 'fix_id' => $c['fix'] ) ); }
				elseif ( 'fail' === $c['status'] && $c['tab'] ) { $body .= '<a class="ss-btn" href="' . esc_url( self::url( $c['tab'] ) ) . '">Review</a>'; }
				$body .= '</div>';
			}
		}
		self::card( 'Score breakdown — every deduction explained', $body, 'ss-score-breakdown' );

		$history = (array) get_option( 'siteshield_score_history', array() );
		$body = '';
		if ( count( $history ) < 2 ) { $body .= '<p class="ss-empty">Score trend builds daily. Come back tomorrow to see movement.</p>'; }
		else {
			$body .= '<div class="ss-graph" role="img" aria-label="Score history">';
			foreach ( array_slice( $history, -30, null, true ) as $day => $value ) {
				$body .= '<div class="ss-barcol" title="' . esc_attr( $day . ': ' . $value . '/100' ) . '"><div class="ss-barstack" style="height:' . esc_attr( max( 2, (int) $value ) ) . '%"><i class="ss-seg-logins" style="flex:1"></i></div><small>' . esc_html( substr( $day, 8, 2 ) ) . '</small></div>';
			}
			$body .= '</div>';
		}
		$scan_history = (array) get_option( 'siteshield_scan_history', array() );
		$body .= '<p>Scans recorded: <strong>' . esc_html( count( $scan_history ) ) . '</strong> · Log rows: <strong>' . esc_html( SiteShield_Log::rows() ) . '</strong></p>'
			. self::action_form( 'export_report', 'Export security report (.txt)', 'ss-btn ss-btn-primary' ) . ' '
			. self::action_form( 'weekly_now', 'Send weekly summary now', 'ss-btn' );
		self::card( 'Reports & analytics — history and export', $body, 'ss-reports-history' );

		self::settings_form_open( 'save_reports' );
		$body = self::toggle_row( 'weekly_report', 'Weekly email summary', 'Plain-language score, threats, scan status and top fixes, every week.' )
			. '<p class="ss-note">WhatsApp weekly summary needs a WhatsApp provider webhook (Settings → Integrations) — not connected yet until configured.</p>'
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save report settings</button></p>';
		self::card( 'Scheduled reports', $body, 'ss-scheduled-reports' );
		echo '</form>';
	}

	/* ---------------- Settings ---------------- */
	private static function screen_settings() {
		$s = SiteShield_Settings::all();
		$theme = self::theme();
		$body = '<p>Dashboard colour: <strong>' . esc_html( ucfirst( $theme ) ) . '</strong> (switch at the top of every SiteShield screen; saved to your user profile).</p>'
			. '<form method="post" class="ss-inline">' . wp_nonce_field( 'siteshield_action', '_ss_nonce', true, false )
			. '<input type="hidden" name="ss_action" value="set_theme">'
			. '<button type="submit" name="theme" value="dark" class="ss-btn' . ( 'dark' === $theme ? ' ss-btn-primary' : '' ) . '" data-ss-set-theme="dark">Dark</button> '
			. '<button type="submit" name="theme" value="light" class="ss-btn' . ( 'light' === $theme ? ' ss-btn-primary' : '' ) . '" data-ss-set-theme="light">Light</button></form>'
			. '<p class="ss-note">Performance: no CSS/JS for front-end visitors; admin assets only on SiteShield screens; scans/baseline chunked (8s budget); counters cached; log indexed and pruned. Log rows: <strong>' . esc_html( SiteShield_Log::rows() ) . '</strong>.</p>';
		self::card( 'General', $body, 'ss-settings-general' );

		self::settings_form_open( 'save_alerts' );
		$body = '<div class="ss-formgrid">'
			. '<label>Alert email (blank = admin email)<input type="email" name="alert_email" value="' . esc_attr( $s['alert_email'] ) . '"></label>'
			. '<label>Bulk-action alert threshold (items)<input type="number" name="bulk_access_threshold" min="5" value="' . esc_attr( $s['bulk_access_threshold'] ) . '"></label>'
			. '<label>Activity log retention (days)<input type="number" name="log_retention_days" min="7" max="365" value="' . esc_attr( $s['log_retention_days'] ) . '"></label>'
			. '</div>'
			. self::toggle_row( 'alert_email_enabled', 'Email alerts', 'Lockouts, scan findings, new admins, exports, content/file changes, downtime, spikes.' )
			. self::toggle_row( 'downtime_check', 'Downtime self-check (hourly)', 'Runs inside WordPress; use an external monitor for true downtime alerts.' )
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save notification settings</button></p>';
		self::card( 'Notifications', $body, 'ss-settings-notifications' );
		echo '</form>';

		self::settings_form_open( 'save_integrations' );
		$idx = SiteShield_Updates::index();
		$body = '<table class="ss-table"><tbody>'
			. '<tr><td><strong>Vulnerability data</strong></td><td>' . esc_html( ! empty( $idx['synced'] ) ? 'Connected — synced ' . SiteShield_Util::ago( $idx['synced'] ) : 'Not connected yet — set the index URL in Vulnerability Scanner.' ) . '</td></tr>'
			. '<tr><td><strong>WhatsApp alerts</strong></td><td>' . esc_html( $s['whatsapp_webhook_url'] ? 'Webhook configured.' : 'Not connected yet — add a WhatsApp provider webhook below.' ) . '</td></tr>'
			. '<tr><td><strong>Country data</strong></td><td>' . esc_html( SiteShield_Util::country() ? 'Detected via CDN/provider (' . SiteShield_Util::country() . ').' : 'Not connected yet — needs Cloudflare header or GeoIP provider filter.' ) . '</td></tr>'
			. '<tr><td><strong>Cloud / edge WAF / DDoS</strong></td><td>Not connected — use Cloudflare/CDN + host for flood protection.</td></tr>'
			. '</tbody></table>'
			. '<div class="ss-formgrid">'
			. '<label>WhatsApp provider webhook URL<input type="url" name="whatsapp_webhook_url" value="' . esc_attr( $s['whatsapp_webhook_url'] ) . '" placeholder="https://provider.example/webhook"></label>'
			. '<label>WhatsApp provider token<input type="password" name="whatsapp_token" value="' . esc_attr( $s['whatsapp_token'] ) . '" autocomplete="off"></label>'
			. '</div>'
			. '<p class="ss-note">WhatsApp needs a provider (WhatsApp Business API gateway). SiteShield POSTs JSON alerts to your provider webhook; without one, WhatsApp alerts cannot be sent.</p>'
			. '<p><button class="ss-btn ss-btn-primary" type="submit">Save integrations</button></p>';
		self::card( 'Integrations', $body, 'ss-settings-integrations' );
		echo '</form>';

		$uptime = get_option( 'siteshield_uptime', array() );
		$body = self::action_form( 'test_email', 'Send test email', 'ss-btn' ) . ' '
			. self::action_form( 'test_whatsapp', 'Test WhatsApp webhook', 'ss-btn' ) . ' '
			. self::action_form( 'downtime_now', 'Run downtime check now', 'ss-btn' )
			. '<p>Site status: <strong>' . esc_html( ! empty( $uptime ) ? ( $uptime['ok'] ? 'SITE ONLINE' : 'SITE OFFLINE' ) . ' (checked ' . SiteShield_Util::ago( $uptime['checked'] ) . ', HTTP ' . $uptime['code'] . ')' : 'not checked yet' ) . '</strong></p>';
		self::card( 'Tests & status', $body );
	}

	/* ---------------- Actions ---------------- */
	public static function handle_actions() {
		if ( empty( $_POST['ss_action'] ) ) { return; } // phpcs:ignore
		if ( ! current_user_can( 'manage_options' ) ) { wp_die( esc_html__( 'No permission.', 'siteshield' ) ); }
		check_admin_referer( 'siteshield_action', '_ss_nonce' );
		$action = sanitize_key( wp_unslash( $_POST['ss_action'] ) ); // phpcs:ignore
		$msg = ''; $err = '';
		$lines = static function ( $key ) {
			$raw = isset( $_POST[ $key ] ) ? sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ) : ''; // phpcs:ignore
			return array_values( array_filter( array_map( 'trim', preg_split( '/\r\n|\r|\n/', $raw ) ) ) );
		};
		$bool = static function ( $key ) { return isset( $_POST[ $key ] ) ? 1 : 0; }; // phpcs:ignore
		$int = static function ( $key, $default = 0 ) { return isset( $_POST[ $key ] ) ? (int) $_POST[ $key ] : $default; }; // phpcs:ignore
		$str = static function ( $key ) { return isset( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : ''; }; // phpcs:ignore

		switch ( $action ) {
			case 'set_theme':
				$theme = 'light' === $str( 'theme' ) ? 'light' : 'dark';
				update_user_meta( get_current_user_id(), 'siteshield_theme', $theme );
				$msg = 'Colour switch: ' . ucfirst( $theme ) . ' theme saved for your account.';
				break;
			case 'run_scan':
				$mode = 'quick' === $str( 'mode' ) ? 'quick' : 'full';
				SiteShield_Scanner::start_scan( 'manual', $mode );
				$msg = ucfirst( $mode ) . ' scan started/finished in background chunks. Refresh Malware Scanner for findings.';
				break;
			case 'fix':
			case 'fix_all_safe':
				$ids = 'fix_all_safe' === $action
					? array( 'file_editor', 'php_uploads', 'sensitive_files', 'dir_listing', 'headers', 'xmlrpc_limit', 'enumeration', 'spam_on', 'firewall_patterns', 'scan_on_upload', 'scheduled_scan', 'auto_update_minor' )
					: array( $str( 'fix_id' ) );
				$done = array(); $failed = array();
				foreach ( $ids as $id ) {
					$r = self::apply_fix( $id );
					if ( is_wp_error( $r ) ) { $failed[] = $r->get_error_message(); }
					else { $done[] = is_string( $r ) ? $r : $id; }
				}
				if ( $failed ) {
					$err = implode( ' ', $failed ) . ( $done ? ' (Applied: ' . implode( '; ', $done ) . '.)' : '' );
				} else {
					$msg = 'Fix applied: ' . implode( '; ', $done ) . '. Score updated.';
				}
				break;
			case 'save_hardening':
				SiteShield_Settings::update( array(
					'disable_file_editor' => $bool( 'disable_file_editor' ), 'security_headers' => $bool( 'security_headers' ),
					'csp_report_only' => $bool( 'csp_report_only' ),
					'restrict_uploads' => $bool( 'restrict_uploads' ), 'rest_user_restrict' => $bool( 'rest_user_restrict' ) ) );
				$msg = 'Hardening settings saved.'; break;
			case 'save_login':
				$xmlrpc = $str( 'xmlrpc_mode' );
				$app = $str( 'app_passwords' );
				SiteShield_Settings::update( array(
					'login_max_attempts' => max( 3, $int( 'login_max_attempts', 5 ) ),
					'login_lockout_mins' => max( 1, $int( 'login_lockout_mins', 15 ) ),
					'session_timeout_hours' => max( 0, $int( 'session_timeout_hours' ) ),
					'xmlrpc_mode' => in_array( $xmlrpc, array( 'on', 'limit', 'off' ), true ) ? $xmlrpc : 'limit',
					'app_passwords' => in_array( $app, array( 'allow', 'admins', 'disable' ), true ) ? $app : 'allow',
					'strong_passwords' => $bool( 'strong_passwords' ), 'honeypot_login' => $bool( 'honeypot_login' ),
					'honeypot_register' => $bool( 'honeypot_register' ), 'block_enumeration' => $bool( 'block_enumeration' ),
					'single_admin_session' => $bool( 'single_admin_session' ),
					'captcha_after_failures' => $bool( 'captcha_after_failures' ),
					'per_account_lockout' => $bool( 'per_account_lockout' ),
					'disposable_email_block' => $bool( 'disposable_email_block' ),
					'two_factor_roles' => array_map( 'sanitize_key', (array) ( $_POST['two_factor_roles'] ?? array() ) ), // phpcs:ignore
				) );
				$msg = 'Login settings saved.'; break;
			case 'save_custom_urls':
				$login = SiteShield_Login::validate_slug( $str( 'custom_login_slug' ) );
				$reg = is_wp_error( $login ) ? $login : SiteShield_Login::validate_slug( $str( 'custom_register_slug' ), $login );
				if ( is_wp_error( $login ) ) { $err = $login->get_error_message(); }
				elseif ( is_wp_error( $reg ) ) { $err = $reg->get_error_message(); }
				else {
					SiteShield_Settings::update( array( 'custom_login_slug' => $login, 'custom_register_slug' => $reg, 'allow_registration' => $bool( 'allow_registration' ) ) );
					$msg = 'URLs saved.' . ( $login ? ' Your login is now ' . home_url( '/' . $login . '/' ) . ' — bookmark it.' : '' );
					SiteShield_Log::add( 'system', 'warn', 'Custom login/registration URLs updated.' );
				}
				break;
			case 'recovery_generate':
				$url = SiteShield_Recovery::generate( get_current_user_id() );
				if ( is_wp_error( $url ) ) { $err = $url->get_error_message(); }
				else {
					set_transient( 'ss_recovery_link_' . get_current_user_id(), $url, 300 );
					$msg = 'Recovery link generated — copy it from the Emergency recovery card now (shown once).';
				}
				break;
			case 'recovery_email':
				$r = SiteShield_Recovery::email_unlock( get_current_user_id() );
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); }
				else { $msg = 'Unlock link emailed to the site admin address (' . get_option( 'admin_email' ) . ').'; }
				break;
			case 'recovery_revoke':
				SiteShield_Recovery::revoke( get_current_user_id() );
				$msg = 'Recovery link revoked.'; break;
			case 'session_revoke':
				$ok = SiteShield_Login::revoke_session( $int( 'user_id' ), $str( 'token' ) );
				if ( $ok ) { $msg = 'Session revoked.'; SiteShield_Log::add( 'user', 'warn', 'Admin revoked a session for user ID ' . $int( 'user_id' ) . '.' ); }
				else { $err = 'Session not found (already expired?).'; }
				break;
			case 'start_2fa':
				update_user_meta( get_current_user_id(), 'siteshield_2fa_pending', SiteShield_Login::totp_secret() );
				$msg = 'Enter the secret in your authenticator app, then confirm with a code.'; break;
			case 'confirm_2fa':
				$pending = get_user_meta( get_current_user_id(), 'siteshield_2fa_pending', true );
				if ( $pending && SiteShield_Login::totp_verify( $pending, $str( 'code' ) ) ) {
					update_user_meta( get_current_user_id(), 'siteshield_2fa_secret', $pending );
					delete_user_meta( get_current_user_id(), 'siteshield_2fa_pending' );
					SiteShield_Log::add( 'user', 'info', '2FA enabled for "' . wp_get_current_user()->user_login . '".' );
					$msg = '2FA enabled for your account.';
				} else { $err = 'Code did not match. Check your authenticator app time and try again.'; }
				break;
			case 'disable_2fa':
				delete_user_meta( get_current_user_id(), 'siteshield_2fa_secret' );
				$msg = '2FA disabled for your account.'; break;
			case 'save_firewall':
				$mode = $str( 'firewall_mode' );
				$rules = array();
				foreach ( $lines( 'custom_rules' ) as $rule ) {
					$re = '/' . str_replace( '/', '\/', $rule ) . '/i';
					if ( strlen( $rule ) <= 300 && false !== @preg_match( $re, '' ) ) { $rules[] = $rule; }
					else { $err = 'Custom rule skipped (invalid regex or too long): ' . substr( $rule, 0, 60 ); }
				}
				SiteShield_Settings::update( array(
					'firewall_mode' => in_array( $mode, array( 'report', 'block', 'strict' ), true ) ? $mode : 'report',
					'rate_login' => max( 5, $int( 'rate_login', 20 ) ), 'rate_xmlrpc' => max( 5, $int( 'rate_xmlrpc', 30 ) ),
					'rate_rest' => max( 30, $int( 'rate_rest', 300 ) ),
					'rate_search' => max( 5, $int( 'rate_search', 60 ) ), 'rate_ajax' => max( 10, $int( 'rate_ajax', 180 ) ),
					'spike_threshold' => max( 10, $int( 'spike_threshold', 100 ) ),
					'ip_allow' => $lines( 'ip_allow' ), 'ip_block' => $lines( 'ip_block' ),
					'custom_rules' => $rules,
					'firewall_patterns' => $bool( 'firewall_patterns' ),
					'trust_proxy_headers' => $bool( 'trust_proxy_headers' ),
				) );
				if ( ! $err ) { $msg = 'Firewall settings saved (mode: ' . self::mode_label() . ').'; }
				break;
			case 'save_bot':
				SiteShield_Settings::update( array(
					'bad_bots' => $lines( 'bad_bots' ), 'good_bots' => $lines( 'good_bots' ),
					'spam_keywords' => $lines( 'spam_keywords' ), 'spam_max_links' => max( 0, $int( 'spam_max_links', 3 ) ),
					'rate_submit' => max( 1, $int( 'rate_submit', 10 ) ),
					'verify_crawlers' => $bool( 'verify_crawlers' ),
					'scraping_protection' => $bool( 'scraping_protection' ), 'hotlink_protection' => $bool( 'hotlink_protection' ),
					'honeypot_comment' => $bool( 'honeypot_comment' ), 'honeypot_contact' => $bool( 'honeypot_contact' ),
					'spam_filter' => $bool( 'spam_filter' ),
				) );
				$msg = 'Bot & spam settings saved.'; break;
			case 'country_add':
				$codes = array_map( static function ( $c ) { return strtoupper( sanitize_text_field( $c ) ); }, (array) ( $_POST['countries'] ?? array() ) ); // phpcs:ignore
				$mode = 'full' === $str( 'country_mode' ) ? 'full' : 'login';
				$rules = (array) SiteShield_Settings::get( 'country_rules', array() );
				$own = SiteShield_Util::country();
				foreach ( $codes as $code ) { if ( 2 === strlen( $code ) ) { $rules[ $code ] = $mode; } }
				SiteShield_Settings::update( array( 'country_rules' => $rules ) );
				$msg = count( $codes ) . ' countr' . ( 1 === count( $codes ) ? 'y' : 'ies' ) . ' added (' . ( 'full' === $mode ? 'block browsing and login' : 'allow browsing, block login' ) . ').';
				if ( $own && in_array( $own, $codes, true ) ) { $msg .= ' Warning: your own detected country (' . $own . ') is in the list — your IP allow list can override it.'; }
				break;
			case 'country_bulk':
				$codes = array_map( static function ( $c ) { return strtoupper( sanitize_text_field( $c ) ); }, (array) ( $_POST['codes'] ?? array() ) ); // phpcs:ignore
				$mode = $str( 'bulk_mode' );
				$rules = (array) SiteShield_Settings::get( 'country_rules', array() );
				foreach ( $codes as $code ) {
					if ( 'remove' === $mode ) { unset( $rules[ $code ] ); } else { $rules[ $code ] = 'full' === $mode ? 'full' : 'login'; }
				}
				SiteShield_Settings::update( array( 'country_rules' => $rules ) );
				$msg = 'Country rules updated for ' . count( $codes ) . ' countr' . ( 1 === count( $codes ) ? 'y' : 'ies' ) . '.'; break;
			case 'spam_approve':
				wp_set_comment_status( $int( 'comment_id' ), 'approve' ); delete_comment_meta( $int( 'comment_id' ), '_ss_quarantine' );
				$msg = 'Comment approved.'; break;
			case 'spam_delete':
				wp_delete_comment( $int( 'comment_id' ), true ); $msg = 'Comment deleted.'; break;
			case 'spam_block':
				$comment = get_comment( $int( 'comment_id' ) );
				if ( $comment && $comment->comment_author_IP ) {
					$block = (array) SiteShield_Settings::get( 'ip_block', array() );
					$block[] = $comment->comment_author_IP;
					SiteShield_Settings::update( array( 'ip_block' => array_values( array_unique( $block ) ) ) );
					wp_delete_comment( $comment->comment_ID, true );
					$msg = 'Sender IP blocked and comment deleted.';
				} else { $err = 'No sender IP on that comment.'; }
				break;
			case 'save_scanner':
				SiteShield_Settings::update( array(
					'scan_on_upload' => $bool( 'scan_on_upload' ), 'scheduled_scan' => $bool( 'scheduled_scan' ),
					'content_monitor' => $bool( 'content_monitor' ),
					'monitor_pages' => array_map( 'intval', (array) ( $_POST['monitor_pages'] ?? array() ) ), // phpcs:ignore
				) );
				SiteShield_Scanner::content_baseline( true );
				$msg = 'Scanner settings saved; content baseline refreshed.'; break;
			case 'clean_post':
				$r = SiteShield_Scanner::clean_post( $int( 'post_id' ) );
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); } else { $msg = 'Injected fragment cleaned (original backed up, rescanned).'; }
				break;
			case 'quarantine_file':
				$r = SiteShield_Scanner::quarantine_file( $str( 'file' ) );
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); } else { $msg = 'File quarantined — restore is available in Malware Scanner → Quarantine.'; }
				break;
			case 'quarantine_restore':
				$r = SiteShield_Scanner::restore_quarantine( $str( 'qid' ) );
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); } else { $msg = 'Quarantined file restored to its original location.'; }
				break;
			case 'quarantine_delete':
				$r = SiteShield_Scanner::delete_quarantine( $str( 'qid' ) );
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); } else { $msg = 'Quarantined file permanently deleted.'; }
				break;
			case 'delete_file':
				$r = SiteShield_Scanner::delete_file( $str( 'file' ) );
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); } else { $msg = 'File deleted.'; }
				break;
			case 'repair_file':
				$r = SiteShield_Scanner::repair_core_file( $str( 'file' ) );
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); } else { $msg = 'Core file repaired to official original.'; }
				break;
			case 'baseline_build':
				SiteShield_Integrity::start_build( 'manual' );
				$msg = 'File-integrity baseline building in background chunks. Refresh File Integrity in a minute.';
				break;
			case 'baseline_check':
				$changes = SiteShield_Integrity::check( false );
				$msg = null === $changes ? 'No baseline yet — build one first.'
					: ( $changes ? count( $changes ) . ' file change(s) found — review below.' : 'Files match the baseline. No unexplained changes.' );
				break;
			case 'seo_baseline_set':
				SiteShield_Audit::seo_baseline( true );
				$msg = 'SEO baseline approved.'; break;
			case 'content_check':
				$changes = SiteShield_Scanner::content_check( false );
				$msg = $changes ? count( $changes ) . ' unexpected content change(s) found.' : 'Content matches baseline.'; break;
			case 'content_approve':
				SiteShield_Scanner::content_baseline( true );
				update_option( 'siteshield_content_changes', array(), false );
				$msg = 'Change approved; baseline updated.'; break;
			case 'content_restore':
				$r = SiteShield_Scanner::restore_previous( $int( 'post_id' ) );
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); } else { $msg = 'Previous version restored.'; }
				break;
			case 'save_updates':
				$auto = $str( 'auto_update_core' );
				SiteShield_Settings::update( array(
					'auto_update_core' => in_array( $auto, array( 'off', 'minor', 'all' ), true ) ? $auto : 'minor',
					'vuln_index_url' => esc_url_raw( wp_unslash( $_POST['vuln_index_url'] ?? '' ) ), // phpcs:ignore
					'auto_update_plugins' => $bool( 'auto_update_plugins' ), 'auto_update_themes' => $bool( 'auto_update_themes' ),
				) );
				$msg = 'Update settings saved.'; break;
			case 'sync_index':
				$r = SiteShield_Updates::sync_index();
				if ( is_wp_error( $r ) ) { $err = 'Vulnerability data: not connected yet. ' . $r->get_error_message(); }
				else { $msg = 'Vulnerability data synced: ' . $r . ' records.'; }
				break;
			case 'force_logout':
				WP_Session_Tokens::get_instance( $int( 'user_id' ) )->destroy_all();
				$msg = 'User signed out everywhere.'; break;
			case 'remind_2fa':
				$u = get_userdata( $int( 'user_id' ) );
				if ( $u ) { wp_mail( $u->user_email, 'Please enable two-factor authentication', 'Hi ' . $u->display_name . ",\n\nPlease enable two-factor authentication for your account on " . home_url( '/' ) . " (SiteShield → Login Security).\n" ); $msg = 'Reminder sent to ' . $u->user_email . '.'; }
				break;
			case 'remove_user':
				require_once ABSPATH . 'wp-admin/includes/user.php';
				$uid = $int( 'user_id' );
				if ( $uid === get_current_user_id() ) { $err = 'You cannot remove yourself.'; }
				elseif ( wp_delete_user( $uid, get_current_user_id() ) ) { $msg = 'User removed; content reassigned to you.'; }
				else { $err = 'Could not remove user.'; }
				break;
			case 'save_alerts':
				SiteShield_Settings::update( array(
					'alert_email' => sanitize_email( wp_unslash( $_POST['alert_email'] ?? '' ) ), // phpcs:ignore
					'bulk_access_threshold' => max( 5, $int( 'bulk_access_threshold', 50 ) ),
					'log_retention_days' => max( 7, $int( 'log_retention_days', 90 ) ),
					'alert_email_enabled' => $bool( 'alert_email_enabled' ), 'downtime_check' => $bool( 'downtime_check' ),
				) );
				$msg = 'Notification settings saved.'; break;
			case 'save_integrations':
				SiteShield_Settings::update( array(
					'whatsapp_webhook_url' => esc_url_raw( wp_unslash( $_POST['whatsapp_webhook_url'] ?? '' ) ), // phpcs:ignore
					'whatsapp_token' => $str( 'whatsapp_token' ),
				) );
				$msg = 'Integrations saved.'; break;
			case 'save_reports':
				SiteShield_Settings::update( array( 'weekly_report' => $bool( 'weekly_report' ) ) );
				$msg = 'Report settings saved.'; break;
			case 'weekly_now':
				SiteShield_Audit::weekly_report();
				$msg = 'Weekly summary sent to ' . ( SiteShield_Settings::get( 'alert_email' ) ?: get_option( 'admin_email' ) ) . '.';
				break;
			case 'ssl_check':
				$info = SiteShield_Audit::ssl_info( true );
				$msg = $info['valid_to'] ? 'Certificate checked: expires ' . wp_date( 'Y-m-d', $info['valid_to'] ) . '.' : 'Certificate check: ' . ( $info['error'] ?: 'no certificate found (site may not be on HTTPS).' );
				break;
			case 'dns_check':
				SiteShield_Audit::dns_info( true );
				$msg = 'DNS re-checked.'; break;
			case 'incident_step':
				$step = $str( 'step' );
				if ( isset( SiteShield_Audit::incident_steps()[ $step ] ) ) {
					SiteShield_Audit::incident_set( $step, (bool) $int( 'done' ), $str( 'note' ) );
					$msg = 'Incident step "' . $step . '" updated.';
				} else { $err = 'Unknown incident step.'; }
				break;
			case 'incident_reset':
				update_option( 'siteshield_incident', array(), false );
				SiteShield_Log::add( 'incident', 'info', 'Incident checklist reset.' );
				$msg = 'Incident checklist reset.'; break;
			case 'rotate_salts':
				$r = SiteShield_Audit::rotate_salts();
				if ( is_wp_error( $r ) ) { $err = $r->get_error_message(); }
				else { $msg = 'Salts rotated. Everyone must log in again.'; }
				break;
			case 'force_logout_all':
				$n = SiteShield_Audit::force_logout_all( true );
				$msg = 'All users signed out (' . $n . ' accounts; your session kept).'; break;
			case 'reset_admin_passwords':
				$n = SiteShield_Audit::reset_admin_passwords();
				$msg = 'Password reset links sent to ' . $n . ' administrator(s).'; break;
			case 'export_log':
				$rows = SiteShield_Log::search( $str( 'q' ), $str( 'type' ), $str( 'severity' ), 5000 );
				header( 'Content-Type: text/csv; charset=utf-8' );
				header( 'Content-Disposition: attachment; filename="siteshield-activity-log.csv"' );
				$out = fopen( 'php://output', 'w' );
				fputcsv( $out, array( 'time', 'type', 'severity', 'ip', 'country', 'user_id', 'message' ) );
				foreach ( $rows as $r ) {
					fputcsv( $out, array( wp_date( 'Y-m-d H:i:s', $r->ts ), $r->type, $r->severity, $r->ip, $r->country, $r->user_id, $r->message ) );
				}
				fclose( $out );
				SiteShield_Log::add( 'system', 'info', 'Activity log exported (' . count( $rows ) . ' rows).' );
				exit;
			case 'export_report':
				header( 'Content-Type: text/plain; charset=utf-8' );
				header( 'Content-Disposition: attachment; filename="siteshield-security-report.txt"' );
				echo SiteShield_Audit::report_text(); // phpcs:ignore -- plain-text download.
				exit;
			case 'incident_export':
				header( 'Content-Type: text/plain; charset=utf-8' );
				header( 'Content-Disposition: attachment; filename="siteshield-incident-report.txt"' );
				echo "SiteShield incident report — " . home_url( '/' ) . "\nGenerated: " . wp_date( 'Y-m-d H:i:s' ) . "\n\n"; // phpcs:ignore
				$state = SiteShield_Audit::incident_state();
				foreach ( SiteShield_Audit::incident_steps() as $key => $label ) {
					$s = $state[ $key ] ?? null;
					echo '- [' . ( ! empty( $s['done'] ) ? 'DONE' : 'OPEN' ) . '] ' . $label
						. ( $s ? ' (' . wp_date( 'Y-m-d H:i', $s['ts'] ) . ' by ' . $s['by'] . ( $s['note'] ? ': ' . $s['note'] : '' ) . ')' : '' ) . "\n"; // phpcs:ignore
				}
				echo "\n" . SiteShield_Audit::report_text() . "\n\nRecent activity:\n"; // phpcs:ignore
				foreach ( SiteShield_Log::recent( 50 ) as $r ) {
					echo wp_date( 'Y-m-d H:i', $r->ts ) . ' [' . $r->type . '/' . $r->severity . '] ' . $r->message . "\n"; // phpcs:ignore
				}
				exit;
			case 'test_email':
				$to = SiteShield_Settings::get( 'alert_email' ) ?: get_option( 'admin_email' );
				if ( wp_mail( $to, '[SiteShield] Test alert', 'This is a SiteShield test alert from ' . home_url( '/' ) ) ) { $msg = 'Test email sent to ' . $to . '.'; }
				else { $err = 'wp_mail failed — check your site email setup (SMTP plugin may be needed).'; }
				break;
			case 'test_whatsapp':
				$r = SiteShield_Alerts::test_whatsapp();
				if ( is_wp_error( $r ) ) { $err = 'WhatsApp: not connected yet. ' . $r->get_error_message(); }
				else { $msg = 'WhatsApp provider accepted the test alert.'; }
				break;
			case 'downtime_now':
				$state = SiteShield_Alerts::downtime_check();
				$msg = 'Downtime self-check: ' . ( $state['ok'] ? 'SITE ONLINE (HTTP ' . $state['code'] . ').' : 'SITE OFFLINE (HTTP ' . $state['code'] . ').' );
				break;
			default:
				$err = 'Unknown action.';
		}
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'overview'; // phpcs:ignore
		$url = add_query_arg( array_filter( array( 'page' => 'siteshield', 'tab' => $tab, 'ss_msg' => $msg, 'ss_err' => $err ) ), admin_url( 'admin.php' ) );
		delete_transient( 'ss_badges' ); SiteShield_Score::invalidate();
		wp_safe_redirect( $url );
		exit;
	}

	/** Returns true, a success message string, or WP_Error. Never silent. */
	private static function apply_fix( $id ) {
		switch ( $id ) {
			case 'firewall_block':
				SiteShield_Settings::update( array( 'firewall_mode' => 'block' ) );
				return 'firewall set to Blocking';
			case 'firewall_patterns':
				SiteShield_Settings::update( array( 'firewall_patterns' => 1 ) );
				return 'attack patterns on';
			case 'file_editor':
				SiteShield_Settings::update( array( 'disable_file_editor' => 1 ) );
				return 'file editor disabled';
			case 'headers':
				SiteShield_Settings::update( array( 'security_headers' => 1 ) );
				return 'security headers on';
			case 'xmlrpc_limit':
				SiteShield_Settings::update( array( 'xmlrpc_mode' => 'limit' ) );
				return 'XML-RPC rate-limited';
			case 'enumeration':
				SiteShield_Settings::update( array( 'block_enumeration' => 1, 'rest_user_restrict' => 1 ) );
				return 'user enumeration blocked';
			case 'spam_on':
				SiteShield_Settings::update( array( 'spam_filter' => 1, 'honeypot_comment' => 1 ) );
				return 'spam filter on';
			case 'scan_on_upload':
				SiteShield_Settings::update( array( 'scan_on_upload' => 1 ) );
				return 'scan on upload on';
			case 'scheduled_scan':
				SiteShield_Settings::update( array( 'scheduled_scan' => 1 ) );
				return 'scheduled scan on';
			case 'auto_update_minor':
				SiteShield_Settings::update( array( 'auto_update_core' => 'minor' ) );
				return 'core security auto-updates on';
			case 'php_uploads':
				$r = SiteShield_Hardening::fix_php_in_uploads();
				return is_wp_error( $r ) ? $r : 'PHP blocked in uploads (.htaccess)';
			case 'sensitive_files':
				$r = SiteShield_Hardening::fix_sensitive_files();
				return is_wp_error( $r ) ? $r : 'sensitive files protected (.htaccess)';
			case 'dir_listing':
				$r = SiteShield_Hardening::fix_directory_listing();
				return is_wp_error( $r ) ? $r : 'directory listing off (.htaccess)';
			case 'permissions':
				$results = SiteShield_Hardening::fix_permissions();
				$ok = array(); $failed = array();
				foreach ( $results as $r ) {
					if ( $r['ok'] ) { $ok[] = $r['name'] . ' ' . $r['before'] . '→' . $r['after']; }
					else { $failed[] = $r['name'] . ' (' . $r['before'] . ', target ' . $r['target'] . '): ' . $r['reason']; }
				}
				if ( $failed ) {
					return new WP_Error( 'ss_perm',
						'Permissions: ' . ( $ok ? 'fixed ' . implode( ', ', $ok ) . '. ' : 'nothing could be changed. ' )
						. 'FAILED: ' . implode( ' ', $failed )
						. ' Manual steps: host File Manager/cPanel/FTP → wp-config.php 600, .htaccess 644, WordPress root/wp-content/uploads 755.' );
				}
				return 'permissions fixed and verified (' . implode( ', ', $ok ) . ')';
			case 'build_baseline':
				SiteShield_Integrity::start_build( 'manual' );
				return 'file baseline building in background';
			case 'run_scan':
				SiteShield_Scanner::start_scan( 'fix', 'full' );
				return 'scan started';
			case 'custom_login':
				$slug = 'ss-login-' . strtolower( wp_generate_password( 6, false ) );
				SiteShield_Settings::update( array( 'custom_login_slug' => $slug ) );
				SiteShield_Log::add( 'system', 'warn', 'Custom login URL set to /' . $slug . '/ via one-click fix.' );
				return 'custom login URL set to /' . $slug . '/ — bookmark it now';
		}
		return new WP_Error( 'ss_fix', 'Unknown fix: ' . $id );
	}
}
