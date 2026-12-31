<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SiteShield_Hardening {
	public static function init() {
		add_filter( 'map_meta_cap', array( __CLASS__, 'deny_file_edit' ), 10, 2 );
		add_action( 'send_headers', array( __CLASS__, 'headers' ) );
		add_filter( 'upload_mimes', array( __CLASS__, 'upload_mimes' ) );
		add_filter( 'wp_handle_upload_prefilter', array( __CLASS__, 'upload_prefilter' ) );
	}

	public static function deny_file_edit( $caps, $cap ) {
		if ( SiteShield_Settings::get( 'disable_file_editor' ) && in_array( $cap, array( 'edit_files', 'edit_plugins', 'edit_themes' ), true ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}
	public static function file_editor_disabled() {
		return ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) || (bool) SiteShield_Settings::get( 'disable_file_editor' );
	}
	public static function headers() {
		if ( ! SiteShield_Settings::get( 'security_headers' ) || headers_sent() ) { return; }
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		header( 'Permissions-Policy: geolocation=(), microphone=(), camera=()' );
		if ( is_ssl() ) { header( 'Strict-Transport-Security: max-age=31536000; includeSubDomains' ); }
		// CSP is staged: report-only first so it can never break the site.
		if ( SiteShield_Settings::get( 'csp_report_only' ) ) {
			header( "Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'self'" );
		}
	}
	public static function upload_mimes( $mimes ) {
		if ( SiteShield_Settings::get( 'restrict_uploads' ) ) {
			unset( $mimes['php'], $mimes['html'], $mimes['htm'], $mimes['exe'], $mimes['sh'], $mimes['svg'] );
		}
		return $mimes;
	}
	public static function upload_prefilter( $file ) {
		if ( ! SiteShield_Settings::get( 'restrict_uploads' ) ) { return $file; }
		$name = isset( $file['name'] ) ? strtolower( $file['name'] ) : '';
		$dangerous = '/\.(php\d*|phtml|phar|cgi|pl|asp|aspx|jsp|exe|sh|bat|com|html?|svg|js)$/';
		$double = '/\.(php\d*|phtml)\.[a-z0-9]+$/';
		if ( preg_match( $dangerous, $name ) || preg_match( $double, $name ) ) {
			// Only administrators may even attempt unusual types, and never executables.
			if ( ! current_user_can( 'manage_options' ) || preg_match( '/\.(php\d*|phtml|phar|exe|sh)$/', $name ) ) {
				$file['error'] = __( 'This file type is blocked by SiteShield upload restrictions.', 'siteshield' );
				SiteShield_Log::add( 'firewall', 'warn', 'Blocked upload of "' . $name . '".' );
			}
		}
		return $file;
	}

	/* ---------- .htaccess helpers (Apache) ---------- */
	public static function is_apache() {
		$s = isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '';
		return false !== stripos( $s, 'apache' ) || false !== stripos( $s, 'litespeed' ) || file_exists( ABSPATH . '.htaccess' );
	}
	public static function htaccess_block( $marker, $rules, $dir = null ) {
		$file = ( $dir ?: ABSPATH ) . '.htaccess';
		$existing = file_exists( $file ) ? (string) file_get_contents( $file ) : '';
		$block = "# BEGIN SiteShield $marker\n$rules\n# END SiteShield $marker\n";
		$pattern = '/# BEGIN SiteShield ' . preg_quote( $marker, '/' ) . '.*?# END SiteShield ' . preg_quote( $marker, '/' ) . "\n?/s";
		$new = preg_match( $pattern, $existing ) ? preg_replace( $pattern, $block, $existing ) : $block . $existing;
		if ( ! is_writable( $file ) && ! is_writable( dirname( $file ) ) ) {
			return new WP_Error( 'ss_ht', 'Cannot write ' . $file . ' (permissions). Add these rules manually or ask your host.' );
		}
		return false !== file_put_contents( $file, $new ) ? true : new WP_Error( 'ss_ht', 'Failed writing ' . $file );
	}
	public static function htaccess_has( $marker, $dir = null ) {
		$file = ( $dir ?: ABSPATH ) . '.htaccess';
		return file_exists( $file ) && false !== strpos( (string) file_get_contents( $file ), "# BEGIN SiteShield $marker" );
	}

	public static function fix_php_in_uploads() {
		$up = wp_upload_dir();
		$rules = "<FilesMatch \"\\.(php\\d*|phtml|phar|cgi|pl|asp|aspx|jsp)$\">\n  Require all denied\n</FilesMatch>\nOptions -ExecCGI";
		return self::htaccess_block( 'uploads-php', $rules, trailingslashit( $up['basedir'] ) );
	}
	public static function php_in_uploads_blocked() {
		$up = wp_upload_dir();
		return self::htaccess_has( 'uploads-php', trailingslashit( $up['basedir'] ) );
	}
	public static function fix_sensitive_files() {
		$rules = "<FilesMatch \"^(wp-config\\.php|\\.htaccess|readme\\.html|license\\.txt|\\.env|composer\\.(json|lock))$\">\n  Require all denied\n</FilesMatch>\nRedirectMatch 403 ^/\\.(git|svn|env)(/|$)\nRedirectMatch 403 \\.(sql|bak|backup|zip|tar|gz)$";
		return self::htaccess_block( 'sensitive-files', $rules );
	}
	public static function sensitive_files_protected() { return self::htaccess_has( 'sensitive-files' ); }
	public static function fix_directory_listing() {
		return self::htaccess_block( 'no-listing', 'Options -Indexes' );
	}
	public static function directory_listing_off() { return self::htaccess_has( 'no-listing' ); }

	public static function exposed_paths() {
		$found = array();
		foreach ( array( '.git/HEAD', '.env', '.svn/entries', 'wp-config.php.bak', 'backup.sql', 'database.sql', 'dump.sql' ) as $p ) {
			if ( file_exists( ABSPATH . $p ) ) { $found[] = $p; }
		}
		foreach ( glob( ABSPATH . '*.sql' ) ?: array() as $f ) { $found[] = basename( $f ); }
		return array_values( array_unique( $found ) );
	}

	public static function permissions() {
		$up = wp_upload_dir();
		$items = array(
			array( 'wp-config.php', ABSPATH . 'wp-config.php', '600 or 640' ),
			array( '.htaccess', ABSPATH . '.htaccess', '644' ),
			array( 'WordPress root', ABSPATH, '755' ),
			array( 'wp-content', WP_CONTENT_DIR, '755' ),
			array( 'uploads', $up['basedir'], '755' ),
		);
		$out = array();
		foreach ( $items as $i ) {
			$exists = file_exists( $i[1] );
			$perms = $exists ? substr( sprintf( '%o', fileperms( $i[1] ) ), -3 ) : '—';
			// Files: world-writable is too open (.htaccess 666 included).
			// wp-config: any world access is too open. Dirs: world-writable.
			$world = $exists ? (int) substr( $perms, -1 ) : 0;
			$too_open = $exists && ( 'wp-config.php' === $i[0] ? $world > 0 : ( $world & 2 ) !== 0 );
			$owner = '';
			if ( $exists && function_exists( 'posix_getpwuid' ) ) {
				$pw = @posix_getpwuid( fileowner( $i[1] ) );
				$owner = $pw['name'] ?? '';
			}
			$out[] = array( 'name' => $i[0], 'path' => $i[1], 'current' => $perms, 'recommended' => $i[2], 'exists' => $exists, 'too_open' => (bool) $too_open, 'owner' => $owner );
		}
		return $out;
	}
	/**
	 * Honest per-item permission fix. Returns list of
	 * name/before/target/after/ok/reason. Never claims success that
	 * did not verify on disk. Falls back to WP_Filesystem chmod.
	 */
	public static function fix_permissions() {
		$results = array();
		$fs = null;
		foreach ( self::permissions() as $p ) {
			if ( ! $p['exists'] ) {
				$results[] = array( 'name' => $p['name'], 'before' => 'missing', 'target' => $p['recommended'], 'after' => 'missing', 'ok' => false, 'reason' => 'File does not exist.' );
				continue;
			}
			$target = 'wp-config.php' === $p['name'] ? 0600 : ( is_dir( $p['path'] ) ? 0755 : 0644 );
			$target_str = '0' . decoct( $target );
			$before = $p['current'];
			if ( ! $p['too_open'] && (int) $before <= (int) substr( $target_str, 1 ) ) {
				$results[] = array( 'name' => $p['name'], 'before' => $before, 'target' => $target_str, 'after' => $before, 'ok' => true, 'reason' => 'Already sensible.' );
				continue;
			}
			$ok = @chmod( $p['path'], $target );
			if ( ! $ok ) {
				// WP_Filesystem fallback (FTP/SSH credentials if configured).
				if ( null === $fs ) {
					require_once ABSPATH . 'wp-admin/includes/file.php';
					$fs = WP_Filesystem() ? $GLOBALS['wp_filesystem'] : false;
				}
				if ( $fs ) { $ok = (bool) $fs->chmod( $p['path'], $target ); }
			}
			clearstatcache( true, $p['path'] );
			$after = substr( sprintf( '%o', fileperms( $p['path'] ) ), -3 );
			$verified = substr( $target_str, 1 ) === $after;
			$results[] = array(
				'name' => $p['name'], 'before' => $before, 'target' => $target_str, 'after' => $after,
				'ok' => $verified,
				'reason' => $verified ? 'Changed and verified.' : 'Could not change — the web-server user probably does not own this file' . ( $p['owner'] ? ' (owner: ' . $p['owner'] . ')' : '' ) . '. Use your host File Manager/cPanel/FTP to set it to ' . substr( $target_str, 1 ) . '.',
			);
		}
		$ok_names = array_column( array_filter( $results, static function ( $r ) { return $r['ok']; } ), 'name' );
		$fail_names = array_column( array_filter( $results, static function ( $r ) { return ! $r['ok']; } ), 'name' );
		SiteShield_Log::add( 'system', $fail_names ? 'warn' : 'info',
			'Permission fix: OK [' . implode( ', ', $ok_names ) . ']' . ( $fail_names ? ' FAILED [' . implode( ', ', $fail_names ) . ']' : '' ) . '.' );
		return $results;
	}
	public static function web_user() {
		if ( function_exists( 'posix_geteuid' ) && function_exists( 'posix_getpwuid' ) ) {
			$pw = @posix_getpwuid( posix_geteuid() );
			if ( $pw && ! empty( $pw['name'] ) ) { return $pw['name']; }
		}
		return get_current_user();
	}
	/** Salts/keys strength: never returns the values. */
	public static function salts_check() {
		$names = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
		$weak = array(); $seen = array();
		foreach ( $names as $n ) {
			if ( ! defined( $n ) ) { $weak[] = $n . ' (missing)'; continue; }
			$v = (string) constant( $n );
			if ( strlen( $v ) < 32 || 'put your unique phrase here' === $v ) { $weak[] = $n . ' (weak/default)'; }
			if ( isset( $seen[ $v ] ) ) { $weak[] = $n . ' (duplicated)'; }
			$seen[ $v ] = $n;
		}
		return array( 'ok' => ! $weak, 'weak' => $weak );
	}
	public static function debug_log() {
		$paths = array( WP_CONTENT_DIR . '/debug.log', ABSPATH . 'debug.log' );
		foreach ( $paths as $f ) {
			if ( file_exists( $f ) ) { return array( 'found' => true, 'path' => str_replace( ABSPATH, '', $f ), 'size' => filesize( $f ) ); }
		}
		return array( 'found' => false, 'path' => '', 'size' => 0 );
	}
	public static function secure_cookies_check() {
		$https = is_ssl() || 0 === strpos( home_url(), 'https://' );
		return array(
			'https' => $https,
			'force_ssl_admin' => defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN,
			'note' => $https
				? 'Site is on HTTPS, so WordPress marks login cookies Secure. ' . ( defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN ? 'FORCE_SSL_ADMIN is on.' : 'Consider FORCE_SSL_ADMIN in wp-config.php.' )
				: 'Site is not on HTTPS — login cookies are not Secure. Install an SSL certificate first.',
		);
	}
}
