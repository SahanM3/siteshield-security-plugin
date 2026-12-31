<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Always-on, fast checks. No assets, no DB queries for a normal visitor
 * unless something matches (then one log row). Starts in report-only mode.
 */
class SiteShield_Firewall {
	public static function init() {
		add_action( 'init', array( __CLASS__, 'guard' ), 1 );
		add_action( 'init', array( __CLASS__, 'hotlink' ), 2 );
	}

	public static function blocking() {
		return in_array( SiteShield_Settings::get( 'firewall_mode', 'report' ), array( 'block', 'strict' ), true );
	}
	private static function deny( $type, $reason ) {
		// Spike detection: aggregate counter, alert once per hour.
		$spike = SiteShield_Util::bump( 'spike_' . gmdate( 'YmdH' ), 3600 );
		$threshold = max( 10, (int) SiteShield_Settings::get( 'spike_threshold', 100 ) );
		if ( $spike === $threshold ) {
			SiteShield_Alerts::notify( 'Possible attack spike', $spike . ' blocked/would-have-blocked events in the last hour (threshold ' . $threshold . '). Latest: ' . $reason . '. If this is a flood, your CDN/host is the right layer — a plugin cannot stop volumetric DDoS.' );
		}
		if ( self::blocking() ) {
			SiteShield_Log::add( $type, 'warn', 'Blocked: ' . $reason );
			status_header( 403 );
			nocache_headers();
			wp_die( esc_html__( 'Access denied by SiteShield.', 'siteshield' ), esc_html__( 'Forbidden', 'siteshield' ), array( 'response' => 403 ) );
		}
		SiteShield_Log::add( $type, 'info', 'Would have blocked (report-only): ' . $reason );
		return false;
	}

	public static function guard() {
		if ( wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) { return; }
		$ip = SiteShield_Util::ip();
		$allow = (array) SiteShield_Settings::get( 'ip_allow', array() );
		if ( SiteShield_Util::ip_in_list( $ip, $allow ) ) { return; } // Allow list overrides everything.
		$path = SiteShield_Util::path();
		$is_admin_area = false !== strpos( $path, '/wp-admin' );
		$is_login = SiteShield_Util::is_login_path() || self::is_custom_login();
		$is_xmlrpc = false !== strpos( $path, 'xmlrpc.php' );
		$is_rest = false !== strpos( $path, '/wp-json' ) || isset( $_GET['rest_route'] ); // phpcs:ignore
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

		// IP block list.
		if ( SiteShield_Util::ip_in_list( $ip, (array) SiteShield_Settings::get( 'ip_block', array() ) ) ) {
			self::deny( 'firewall', 'IP ' . $ip . ' is on the block list' );
			return;
		}
		// Country rules.
		$rules = (array) SiteShield_Settings::get( 'country_rules', array() );
		if ( $rules ) {
			$cc = SiteShield_Util::country( $ip );
			if ( $cc && isset( $rules[ $cc ] ) ) {
				if ( 'full' === $rules[ $cc ] ) { self::deny( 'country', 'Country ' . $cc . ' fully blocked (' . $ip . ')' ); return; }
				if ( 'login' === $rules[ $cc ] && ( $is_login || $is_admin_area || $is_xmlrpc ) ) {
					self::deny( 'country', 'Country ' . $cc . ' blocked from login (' . $ip . ')' ); return;
				}
			}
		}
		// Bad bots (good-bot allowlist wins).
		if ( $ua ) {
			$good = false;
			foreach ( (array) SiteShield_Settings::get( 'good_bots', array() ) as $g ) {
				if ( $g && false !== stripos( $ua, $g ) ) { $good = true; break; }
			}
			if ( ! $good ) {
				foreach ( (array) SiteShield_Settings::get( 'bad_bots', array() ) as $b ) {
					if ( $b && false !== stripos( $ua, $b ) ) { self::deny( 'bot', 'Bad bot user-agent "' . $b . '" (' . $ip . ')' ); return; }
				}
				if ( SiteShield_Settings::get( 'scraping_protection' ) && preg_match( '/(curl|wget|python-requests|scrapy|httpclient)/i', $ua ) && ! $is_rest ) {
					self::deny( 'bot', 'Scraper-like user-agent (' . $ip . ')' ); return;
				}
			}
		}
		// Fake-crawler verification: a UA claiming to be Googlebot/Bingbot
		// must reverse-resolve to the real crawler domain (cached per IP).
		if ( $ua && SiteShield_Settings::get( 'verify_crawlers' ) && preg_match( '/(Googlebot|Bingbot)/i', $ua, $m ) ) {
			if ( ! self::verify_crawler( $ip, strtolower( $m[1] ) ) ) {
				self::deny( 'bot', 'Fake ' . $m[1] . ' (reverse DNS does not match) (' . $ip . ')' ); return;
			}
		}
		// Rate limits.
		if ( $is_login && 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
			if ( SiteShield_Util::bump( 'rate_login_' . $ip, 300 ) > (int) SiteShield_Settings::get( 'rate_login', 20 ) ) {
				self::deny( 'login', 'Login rate limit exceeded (' . $ip . ')' ); return;
			}
		}
		if ( $is_xmlrpc ) {
			if ( 'off' === SiteShield_Settings::get( 'xmlrpc_mode' ) ) { self::deny( 'firewall', 'XML-RPC disabled (' . $ip . ')' ); return; }
			if ( SiteShield_Util::bump( 'rate_xmlrpc_' . $ip, 300 ) > (int) SiteShield_Settings::get( 'rate_xmlrpc', 30 ) ) {
				self::deny( 'firewall', 'XML-RPC rate limit exceeded (' . $ip . ')' ); return;
			}
		}
		if ( isset( $_GET['s'] ) && ! is_user_logged_in() ) { // phpcs:ignore -- search flood limit.
			if ( SiteShield_Util::bump( 'rate_search_' . $ip, 300 ) > (int) SiteShield_Settings::get( 'rate_search', 60 ) ) {
				self::deny( 'bot', 'Search rate limit exceeded (' . $ip . ')' ); return;
			}
		}
		if ( false !== strpos( $path, 'admin-ajax.php' ) && ! current_user_can( 'manage_options' ) ) {
			if ( SiteShield_Util::bump( 'rate_ajax_' . $ip, 300 ) > (int) SiteShield_Settings::get( 'rate_ajax', 180 ) ) {
				self::deny( 'bot', 'admin-ajax rate limit exceeded (' . $ip . ')' ); return;
			}
		}
		if ( $is_rest ) {
			if ( SiteShield_Util::bump( 'rate_rest_' . $ip, 300 ) > (int) SiteShield_Settings::get( 'rate_rest', 300 ) ) {
				self::deny( 'firewall', 'REST rate limit exceeded (' . $ip . ')' ); return;
			}
		}
		// Attack patterns. Skip logged-in admins in wp-admin to avoid breaking work.
		if ( SiteShield_Settings::get( 'firewall_patterns' ) && ! ( $is_admin_area && current_user_can( 'manage_options' ) ) ) {
			$hit = self::pattern_hit();
			if ( $hit ) { self::deny( 'firewall', $hit . ' (' . $ip . ', ' . $path . ')' ); return; }
		}
	}

	public static function is_custom_login() {
		$slug = SiteShield_Settings::get( 'custom_login_slug' );
		$reg = SiteShield_Settings::get( 'custom_register_slug' );
		$p = trim( SiteShield_Util::path(), '/' );
		$home = trim( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), '/' );
		if ( $home && 0 === strpos( $p, $home . '/' ) ) { $p = substr( $p, strlen( $home ) + 1 ); }
		return ( $slug && $p === $slug ) || ( $reg && $p === $reg );
	}

	/** Returns a label for the first matched pattern, or ''. */
	public static function pattern_hit() {
		$hay = '';
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$hay .= urldecode( $uri ) . "\n";
		foreach ( array( $_GET, $_POST ) as $src ) { // phpcs:ignore WordPress.Security.NonceVerification -- inspection only.
			$flat = array();
			$src = (array) $src;
			array_walk_recursive( $src, static function ( $v ) use ( &$flat ) { $flat[] = is_scalar( $v ) ? (string) $v : ''; } );
			$hay .= implode( "\n", array_slice( $flat, 0, 100 ) ) . "\n";
		}
		// JSON body inspection (capped). Only for JSON POSTs.
		$ctype = isset( $_SERVER['CONTENT_TYPE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['CONTENT_TYPE'] ) ) : '';
		if ( 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? '' ) && false !== stripos( $ctype, 'json' ) ) {
			$raw = file_get_contents( 'php://input', false, null, 0, 20000 );
			if ( $raw ) { $hay .= $raw . "\n"; }
		}
		$hay = substr( $hay, 0, 40000 );
		$patterns = array(
			'SQL injection probe' => '/(\bunion\s+(all\s+)?select\b|\bselect\b.+\bfrom\b.+\bwhere\b|sleep\s*\(|benchmark\s*\(|information_schema|\bor\s+1\s*=\s*1\b|;\s*drop\s+table)/i',
			'XSS probe' => '/(<script\b|javascript\s*:|on(error|load|click)\s*=|<svg\b[^>]*on\w+\s*=|document\.cookie)/i',
			'Directory traversal probe' => '/(\.\.\/|\.\.\\\\|%2e%2e|etc\/passwd|wp-config\.php)/i',
			'File-upload / shell probe' => '/(shell|backdoor|webshell|c99|r57)\.(php|phtml|php\d)|\.php\.(jpg|png|gif)|\.(php|phtml|phar|exe|sh)$/i',
			'Remote file inclusion probe' => '/[?&][^=]+=(https?:)?\/\/[^&\s]+\.(txt|php)/i',
			'Local file inclusion probe' => '/(php:\/\/(filter|input)|expect:\/\/|zip:\/\/|data:text\/plain|\/proc\/self\/environ|\.\.\/\.\.\/wp-config)/i',
			'Remote code execution probe' => '/(;|\||&&|\$\()\s*(wget|curl|bash|sh|nc|python|perl)\b|\b(system|exec|shell_exec|passthru|popen)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',
			'SSRF probe' => '/(169\.254\.169\.254|metadata\.google\.internal|localhost:\d+\/(admin|wp-admin)|127\.0\.0\.1:\d+\/(admin|wp-admin))/i',
			'CSRF-style state change' => '/[?&](action|_wpnonce)=[^&]*[?&].*(delete|trash|remove|update_option)/i',
		);
		// Admin custom rules (one regex per line; invalid regex ignored safely).
		foreach ( (array) SiteShield_Settings::get( 'custom_rules', array() ) as $rule ) {
			$rule = trim( (string) $rule );
			if ( '' === $rule || strlen( $rule ) > 300 ) { continue; }
			$re = '/' . str_replace( '/', '\/', $rule ) . '/i';
			if ( false !== @preg_match( $re, '' ) && preg_match( $re, $hay ) ) { return 'Custom rule matched: ' . substr( $rule, 0, 80 ); }
		}
		// Strict mode adds broader probes.
		if ( 'strict' === SiteShield_Settings::get( 'firewall_mode' ) ) {
			$patterns['Strict: eval/base64 probe'] = '/eval\s*\(\s*base64_decode|base64_decode\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i';
			$patterns['Strict: author enumeration'] = '/[?&]author=\d+/i';
		}
		// Upload-probe pattern only applies to suspicious paths, not normal page slugs.
		foreach ( $patterns as $label => $re ) {
			if ( 'File-upload / shell probe' === $label ) {
				$path = SiteShield_Util::path();
				$core_php = array( '/wp-login.php', '/wp-signup.php', '/wp-activate.php', '/xmlrpc.php', '/index.php', '/wp-cron.php', '/wp-trackback.php', '/wp-comments-post.php', '/wp-mail.php', '/wp-links-opml.php' );
				if ( preg_match( $re, $path ) && false === strpos( $path, '/wp-admin/' ) && false === strpos( $path, '/wp-includes/' ) && ! in_array( $path, $core_php, true ) && ! self::is_custom_login() ) { return $label; }
				continue;
			}
			if ( preg_match( $re, $hay ) ) { return $label; }
		}
		return '';
	}

	public static function verify_crawler( $ip, $which ) {
		$key = 'ss_crawler_' . md5( $ip . $which );
		$cached = get_transient( $key );
		if ( false !== $cached ) { return (bool) $cached; }
		$host = gethostbyaddr( $ip );
		$ok = false;
		if ( $host && $host !== $ip ) {
			$suffixes = 'googlebot' === $which ? array( '.googlebot.com', '.google.com' ) : array( '.search.msn.com' );
			foreach ( $suffixes as $sfx ) {
				if ( substr( $host, -strlen( $sfx ) ) === $sfx ) {
					// Forward-confirm the hostname resolves back to this IP.
					$ok = gethostbyname( $host ) === $ip;
					break;
				}
			}
		}
		set_transient( $key, $ok ? 1 : 0, DAY_IN_SECONDS );
		return $ok;
	}
	public static function hotlink() {
		if ( ! SiteShield_Settings::get( 'hotlink_protection' ) ) { return; }
		$path = SiteShield_Util::path();
		if ( ! preg_match( '/\.(jpe?g|png|gif|webp|svg)$/i', $path ) ) { return; }
		$ref = isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
		if ( $ref && wp_parse_url( $ref, PHP_URL_HOST ) !== wp_parse_url( home_url( '/' ), PHP_URL_HOST ) ) {
			self::deny( 'bot', 'Hotlinked image blocked' );
		}
	}
}
