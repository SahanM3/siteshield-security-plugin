<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SiteShield_Login {
	public static function init() {
		add_action( 'init', array( __CLASS__, 'custom_urls' ), 5 ); // After firewall guard (init:1) so IP/country rules apply to custom URLs too.
		add_filter( 'site_url', array( __CLASS__, 'rewrite_login_post_url' ), 10, 3 );
		add_filter( 'authenticate', array( __CLASS__, 'check_lockout_and_2fa' ), 30, 3 );
		add_action( 'wp_login_failed', array( __CLASS__, 'on_failed' ) );
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
		add_action( 'login_form', array( __CLASS__, 'login_fields' ) );
		add_action( 'register_form', array( __CLASS__, 'register_fields' ) );
		add_filter( 'registration_errors', array( __CLASS__, 'check_register_honeypot' ) );
		add_filter( 'pre_option_users_can_register', array( __CLASS__, 'registration_allowed' ) );
		add_action( 'template_redirect', array( __CLASS__, 'block_enumeration' ) );
		add_filter( 'rest_endpoints', array( __CLASS__, 'restrict_rest_users' ) );
		add_filter( 'xmlrpc_enabled', array( __CLASS__, 'xmlrpc_enabled' ) );
		add_filter( 'xmlrpc_methods', array( __CLASS__, 'xmlrpc_methods' ) );
		add_filter( 'auth_cookie_expiration', array( __CLASS__, 'session_timeout' ) );
		add_action( 'user_profile_update_errors', array( __CLASS__, 'strong_password_check' ), 10, 3 );
		add_filter( 'login_url', array( __CLASS__, 'filter_login_url' ) );
		add_filter( 'register_url', array( __CLASS__, 'filter_register_url' ) );
		add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'app_passwords_available' ), 10, 2 );
		add_action( 'after_password_reset', array( __CLASS__, 'revoke_sessions_on_reset' ) );
		add_action( 'set_user_password', array( __CLASS__, 'revoke_sessions_on_set' ), 10, 2 );
	}

	/* ---------- Custom login / registration URLs ---------- */
	public static function reserved_slugs() {
		return array( 'wp-admin', 'wp-login', 'wp-login.php', 'wp-content', 'wp-includes', 'wp-json', 'admin', 'login', 'register', 'wp-signup.php', 'xmlrpc.php', 'feed', 'sitemap.xml', 'robots.txt' );
	}
	public static function validate_slug( $slug, $other = '' ) {
		$slug = sanitize_title( $slug );
		if ( '' === $slug ) { return ''; }
		if ( in_array( $slug, self::reserved_slugs(), true ) ) { return new WP_Error( 'ss_slug', '"' . $slug . '" is reserved. Choose a different address.' ); }
		if ( $other && $slug === $other ) { return new WP_Error( 'ss_slug', 'Login and registration addresses must be different.' ); }
		return $slug;
	}

	public static function custom_urls() {
		$login_slug = SiteShield_Settings::get( 'custom_login_slug' );
		$reg_slug = SiteShield_Settings::get( 'custom_register_slug' );
		$p = trim( SiteShield_Util::path(), '/' );
		$home = trim( (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH ), '/' );
		if ( $home && 0 === strpos( $p, $home . '/' ) ) { $p = substr( $p, strlen( $home ) + 1 ); }

		if ( $login_slug && $p === $login_slug ) {
			self::serve_login( '' );
		}
		if ( $reg_slug && $p === $reg_slug ) {
			if ( ! SiteShield_Settings::get( 'allow_registration' ) ) { self::registration_disabled_page(); }
			self::serve_login( 'register' );
		}
		// Hide the default endpoints when custom ones are set.
		if ( SiteShield_Util::is_login_path() ) {
			$action = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : ''; // phpcs:ignore
			if ( 'register' === $action && ! SiteShield_Settings::get( 'allow_registration' ) ) { self::registration_disabled_page(); }
			if ( $login_slug && ! in_array( $action, array( 'logout', 'lostpassword', 'rp', 'resetpass', 'confirm_admin_email' ), true ) ) {
				SiteShield_Log::add( 'login', 'info', 'Direct wp-login.php attempt redirected (custom login URL active).' );
				wp_safe_redirect( home_url( '/' ) ); exit;
			}
			if ( $reg_slug && 'register' === $action ) { wp_safe_redirect( home_url( '/' ) ); exit; }
		}
	}
	private static function serve_login( $action ) {
		if ( $action ) { $_REQUEST['action'] = $action; $_GET['action'] = $action; }
		$GLOBALS['pagenow'] = 'wp-login.php';
		require_once ABSPATH . 'wp-login.php';
		exit;
	}
	private static function registration_disabled_page() {
		status_header( 403 );
		wp_die( esc_html__( 'Registration is disabled on this site.', 'siteshield' ), esc_html__( 'Registration disabled', 'siteshield' ), array( 'response' => 403 ) );
	}
	public static function registration_allowed( $value ) {
		return SiteShield_Settings::get( 'allow_registration' ) ? $value : 0;
	}
	/** Point login/registration form posts at the custom slugs. */
	public static function rewrite_login_post_url( $url, $path, $scheme ) {
		if ( false === strpos( (string) $path, 'wp-login.php' ) ) { return $url; }
		if ( preg_match( '/action=(logout|lostpassword|rp|resetpass)/', (string) $path ) ) { return $url; }
		if ( false !== strpos( (string) $path, 'action=register' ) ) {
			$slug = SiteShield_Settings::get( 'custom_register_slug' );
			return $slug ? home_url( '/' . $slug . '/' ) : $url;
		}
		$slug = SiteShield_Settings::get( 'custom_login_slug' );
		return $slug ? home_url( '/' . $slug . '/' ) : $url;
	}
	public static function filter_login_url( $url ) {
		$slug = SiteShield_Settings::get( 'custom_login_slug' );
		return $slug ? home_url( '/' . $slug . '/' ) : $url;
	}
	public static function filter_register_url( $url ) {
		$slug = SiteShield_Settings::get( 'custom_register_slug' );
		return $slug ? home_url( '/' . $slug . '/' ) : $url;
	}

	/* ---------- Honeypot + 2FA fields ---------- */
	private static function honeypot_field() {
		return '<p style="position:absolute;left:-9999px;top:-9999px" aria-hidden="true"><label>Leave this field empty<input type="text" name="ss_hp_website" tabindex="-1" autocomplete="off" value=""></label></p>';
	}
	public static function login_fields() {
		if ( SiteShield_Settings::get( 'honeypot_login' ) ) { echo self::honeypot_field(); } // phpcs:ignore -- static markup.
		// Timing trap: signed render timestamp; instant submits are bots.
		$ts = time();
		echo '<input type="hidden" name="ss_ts" value="' . esc_attr( $ts . '.' . hash_hmac( 'sha256', (string) $ts, wp_salt() ) ) . '">';
		if ( SiteShield_Settings::get( 'captcha_after_failures' ) && self::recent_failures() >= 2 ) {
			$a = random_int( 2, 9 ); $b = random_int( 2, 9 );
			set_transient( 'ss_captcha_' . md5( SiteShield_Util::ip() ), hash( 'sha256', (string) ( $a + $b ) ), 600 );
			echo '<p><label for="ss_captcha">Security check: what is ' . esc_html( $a ) . ' + ' . esc_html( $b ) . '?<br><input type="text" name="ss_captcha" id="ss_captcha" class="input" inputmode="numeric" autocomplete="off" size="20"></label></p>';
		}
		echo '<p><label for="ss_2fa">Two-factor code (if enabled for your account)<br><input type="text" name="ss_2fa" id="ss_2fa" class="input" inputmode="numeric" autocomplete="one-time-code" size="20"></label></p>';
	}
	public static function register_fields() {
		if ( SiteShield_Settings::get( 'honeypot_register' ) ) { echo self::honeypot_field(); } // phpcs:ignore
	}
	private static function honeypot_tripped() {
		return ! empty( $_POST['ss_hp_website'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- login form has no nonce.
	}
	public static function recent_failures() {
		return SiteShield_Util::count( 'fail_' . SiteShield_Util::ip() );
	}
	public static function check_register_honeypot( $errors ) {
		if ( SiteShield_Settings::get( 'disposable_email_block' ) && ! empty( $_POST['user_email'] ) ) { // phpcs:ignore
			$email = sanitize_email( wp_unslash( $_POST['user_email'] ) ); // phpcs:ignore
			if ( SiteShield_Spam::is_disposable( $email ) ) {
				SiteShield_Log::add( 'spam', 'warn', 'Registration blocked: disposable email domain (' . $email . ').' );
				$errors->add( 'ss_disposable', __( 'Please register with a permanent email address.', 'siteshield' ) );
			}
		}
		if ( SiteShield_Spam::submission_rate_exceeded() ) {
			$errors->add( 'ss_rate', __( 'Too many attempts. Please wait a few minutes.', 'siteshield' ) );
		}
		if ( SiteShield_Settings::get( 'honeypot_register' ) && self::honeypot_tripped() ) {
			SiteShield_Log::add( 'spam', 'warn', 'Registration honeypot tripped — bot blocked.' );
			$errors->add( 'ss_hp', __( 'Registration blocked.', 'siteshield' ) );
		}
		return $errors;
	}

	/* ---------- Lockout + 2FA ---------- */
	public static function check_lockout_and_2fa( $user, $username, $password ) {
		if ( SiteShield_Settings::get( 'honeypot_login' ) && self::honeypot_tripped() ) {
			SiteShield_Log::add( 'spam', 'warn', 'Login honeypot tripped — bot blocked.' );
			return new WP_Error( 'ss_hp', __( 'Login blocked.', 'siteshield' ) );
		}
		// Timing trap (only when the timestamp is fresh and valid).
		if ( SiteShield_Settings::get( 'honeypot_login' ) && ! empty( $_POST['ss_ts'] ) ) { // phpcs:ignore
			$parts = explode( '.', sanitize_text_field( wp_unslash( $_POST['ss_ts'] ) ), 2 ); // phpcs:ignore
			if ( 2 === count( $parts ) && hash_equals( hash_hmac( 'sha256', $parts[0], wp_salt() ), $parts[1] ) ) {
				$age = time() - (int) $parts[0];
				if ( $age >= 0 && $age < 2 ) {
					SiteShield_Log::add( 'spam', 'warn', 'Login timing trap: submitted instantly — bot blocked.' );
					return new WP_Error( 'ss_timing', __( 'Login blocked. Please try again.', 'siteshield' ) );
				}
			}
		}
		$ip = SiteShield_Util::ip();
		// Maths check after repeated failures (no external service).
		if ( SiteShield_Settings::get( 'captcha_after_failures' ) && self::recent_failures() >= 2 && ! empty( $username ) ) {
			$expected = get_transient( 'ss_captcha_' . md5( $ip ) );
			$given = isset( $_POST['ss_captcha'] ) ? sanitize_text_field( wp_unslash( $_POST['ss_captcha'] ) ) : ''; // phpcs:ignore
			if ( $expected && ! hash_equals( (string) $expected, hash( 'sha256', trim( $given ) ) ) ) {
				SiteShield_Log::add( 'login', 'warn', 'Maths security check failed for "' . sanitize_text_field( $username ) . '".' );
				return new WP_Error( 'ss_captcha', __( 'Security check answer was wrong. Please try again.', 'siteshield' ) );
			}
		}
		// Per-account lockout (in addition to per-IP).
		if ( SiteShield_Settings::get( 'per_account_lockout' ) && ! empty( $username ) ) {
			$acct_until = (int) get_transient( 'ss_lock_user_' . md5( strtolower( (string) $username ) ) );
			if ( $acct_until > time() ) {
				return new WP_Error( 'ss_locked_user', sprintf( __( 'This account is temporarily locked after repeated failures. Try again in %d minutes, or use the emergency recovery link sent to the site admin email.', 'siteshield' ), max( 1, (int) ceil( ( $acct_until - time() ) / 60 ) ) ) );
			}
		}
		$locked_until = (int) get_transient( 'ss_lock_' . md5( $ip ) );
		if ( $locked_until > time() ) {
			return new WP_Error( 'ss_locked', sprintf( __( 'Too many failed attempts. Try again in %d minutes.', 'siteshield' ), max( 1, (int) ceil( ( $locked_until - time() ) / 60 ) ) ) );
		}
		if ( $user instanceof WP_User ) {
			$secret = get_user_meta( $user->ID, 'siteshield_2fa_secret', true );
			$roles = (array) SiteShield_Settings::get( 'two_factor_roles', array() );
			if ( $secret && array_intersect( $roles, (array) $user->roles ) ) {
				$code = isset( $_POST['ss_2fa'] ) ? sanitize_text_field( wp_unslash( $_POST['ss_2fa'] ) ) : ''; // phpcs:ignore
				if ( ! self::totp_verify( $secret, $code ) ) {
					SiteShield_Log::add( 'login', 'warn', '2FA failed for "' . $user->user_login . '".' );
					return new WP_Error( 'ss_2fa', __( 'Invalid or missing two-factor code.', 'siteshield' ) );
				}
			}
		}
		return $user;
	}
	public static function on_failed( $username ) {
		$ip = SiteShield_Util::ip();
		$max = max( 3, (int) SiteShield_Settings::get( 'login_max_attempts', 5 ) );
		$window = max( 1, (int) SiteShield_Settings::get( 'login_lockout_mins', 15 ) ) * 60;
		$n = SiteShield_Util::bump( 'fail_' . $ip, $window );
		$un = SiteShield_Util::bump( 'fail_user_' . strtolower( (string) $username ), $window );
		if ( SiteShield_Settings::get( 'per_account_lockout' ) && $un >= $max ) {
			set_transient( 'ss_lock_user_' . md5( strtolower( (string) $username ) ), time() + $window, $window );
			SiteShield_Alerts::notify( 'Account locked after repeated failures', 'Account "' . $username . '" locked for ' . SiteShield_Settings::get( 'login_lockout_mins', 15 ) . ' minutes after ' . $un . ' failed logins. Emergency recovery: SiteShield → Login Security → Emergency recovery (or the unlock email option).' );
		}
		SiteShield_Log::add( 'login', 'warn', 'Failed login for "' . sanitize_text_field( $username ) . '" (' . $n . '/' . $max . ' from ' . $ip . ').' );
		if ( $n >= $max ) {
			set_transient( 'ss_lock_' . md5( $ip ), time() + $window, $window );
			SiteShield_Alerts::notify( 'Login lockout', 'IP ' . $ip . ' locked out after ' . $n . ' failed logins (last username "' . $username . '").' );
		}
	}
	public static function on_login( $user_login, $user ) {
		SiteShield_Util::reset_counter( 'fail_' . SiteShield_Util::ip() );
		SiteShield_Util::reset_counter( 'fail_user_' . strtolower( (string) $user_login ) );
		delete_transient( 'ss_captcha_' . md5( SiteShield_Util::ip() ) );
		update_user_meta( $user->ID, 'siteshield_last_login', time() );
		SiteShield_Log::add( 'login', 'info', 'Successful login: "' . $user_login . '".' );
		if ( SiteShield_Settings::get( 'single_admin_session' ) && in_array( 'administrator', (array) $user->roles, true ) ) {
			$sessions = WP_Session_Tokens::get_instance( $user->ID );
			$current = wp_get_session_token();
			foreach ( $sessions->get_all() as $token => $s ) {
				if ( hash( 'sha256', $current ) !== $token ) { $sessions->destroy( $token ); }
			}
		}
	}
	public static function session_timeout( $seconds ) {
		$h = (int) SiteShield_Settings::get( 'session_timeout_hours', 0 );
		return $h > 0 ? $h * HOUR_IN_SECONDS : $seconds;
	}

	/* ---------- Enumeration / XML-RPC / passwords ---------- */
	public static function block_enumeration() {
		if ( ! SiteShield_Settings::get( 'block_enumeration' ) || is_user_logged_in() ) { return; }
		if ( isset( $_GET['author'] ) && is_numeric( $_GET['author'] ) ) { // phpcs:ignore
			SiteShield_Log::add( 'login', 'warn', 'User enumeration attempt (?author=) blocked.' );
			wp_safe_redirect( home_url( '/' ) ); exit;
		}
	}
	public static function restrict_rest_users( $endpoints ) {
		if ( SiteShield_Settings::get( 'rest_user_restrict' ) && ! current_user_can( 'list_users' ) ) {
			unset( $endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
		}
		return $endpoints;
	}
	public static function xmlrpc_enabled( $enabled ) {
		return 'off' === SiteShield_Settings::get( 'xmlrpc_mode' ) ? false : $enabled;
	}
	public static function xmlrpc_methods( $methods ) {
		unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		return $methods;
	}
	public static function strong_password_check( $errors, $update, $user ) {
		if ( ! SiteShield_Settings::get( 'strong_passwords' ) ) { return; }
		$pass = isset( $_POST['pass1'] ) ? (string) wp_unslash( $_POST['pass1'] ) : ''; // phpcs:ignore
		if ( '' === $pass ) { return; }
		$ok = strlen( $pass ) >= 12 && preg_match( '/[a-z]/', $pass ) && preg_match( '/[A-Z]/', $pass ) && preg_match( '/\d/', $pass );
		if ( ! $ok ) { $errors->add( 'ss_weak_pass', __( 'Password must be at least 12 characters with upper, lower and a number (SiteShield policy).', 'siteshield' ) ); }
	}

	public static function app_passwords_available( $available, $user ) {
		$mode = SiteShield_Settings::get( 'app_passwords', 'allow' );
		if ( 'disable' === $mode ) { return false; }
		if ( 'admins' === $mode ) { return $user && in_array( 'administrator', (array) $user->roles, true ); }
		return $available;
	}
	public static function revoke_sessions_on_reset( $user ) {
		if ( $user ) { WP_Session_Tokens::get_instance( $user->ID )->destroy_all(); }
	}
	public static function revoke_sessions_on_set( $password, $user_id ) {
		// Keep the current session if the user changed their own password.
		$sessions = WP_Session_Tokens::get_instance( $user_id );
		$current = get_current_user_id() === (int) $user_id ? wp_get_session_token() : '';
		foreach ( $sessions->get_all() as $token => $s ) {
			if ( $current && hash( 'sha256', $current ) === $token ) { continue; }
			$sessions->destroy( $token );
		}
		SiteShield_Log::add( 'user', 'warn', 'Password changed for user ID ' . $user_id . '; other sessions revoked.' );
	}
	/** Sessions for a user: token-hash => data (never raw tokens). */
	public static function sessions_for( $user_id ) {
		return WP_Session_Tokens::get_instance( $user_id )->get_all();
	}
	public static function revoke_session( $user_id, $token_hash ) {
		$sessions = WP_Session_Tokens::get_instance( $user_id );
		foreach ( array_keys( $sessions->get_all() ) as $token ) {
			if ( hash_equals( $token, (string) $token_hash ) ) { $sessions->destroy( $token ); return true; }
		}
		return false;
	}

	/* ---------- TOTP ---------- */
	public static function totp_secret() {
		$chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; $s = '';
		for ( $i = 0; $i < 32; $i++ ) { $s .= $chars[ random_int( 0, 31 ) ]; }
		return $s;
	}
	private static function base32_decode( $s ) {
		$map = array_flip( str_split( 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' ) );
		$bits = ''; $out = '';
		foreach ( str_split( strtoupper( preg_replace( '/[^A-Z2-7]/', '', $s ) ) ) as $c ) {
			$bits .= str_pad( decbin( $map[ $c ] ), 5, '0', STR_PAD_LEFT );
		}
		foreach ( str_split( $bits, 8 ) as $byte ) { if ( 8 === strlen( $byte ) ) { $out .= chr( bindec( $byte ) ); } }
		return $out;
	}
	public static function totp_code( $secret, $time = null ) {
		$counter = intdiv( $time ?: time(), 30 );
		$bin = pack( 'N*', 0 ) . pack( 'N*', $counter );
		$hash = hash_hmac( 'sha1', $bin, self::base32_decode( $secret ), true );
		$offset = ord( $hash[19] ) & 0x0F;
		$code = ( ( ord( $hash[ $offset ] ) & 0x7F ) << 24 ) | ( ord( $hash[ $offset + 1 ] ) << 16 ) | ( ord( $hash[ $offset + 2 ] ) << 8 ) | ord( $hash[ $offset + 3 ] );
		return str_pad( (string) ( $code % 1000000 ), 6, '0', STR_PAD_LEFT );
	}
	public static function totp_verify( $secret, $code ) {
		$code = preg_replace( '/\D/', '', (string) $code );
		if ( 6 !== strlen( $code ) ) { return false; }
		foreach ( array( -30, 0, 30 ) as $drift ) {
			if ( hash_equals( self::totp_code( $secret, time() + $drift ), $code ) ) { return true; }
		}
		return false;
	}
	public static function otpauth_url( $user, $secret ) {
		return 'otpauth://totp/' . rawurlencode( get_bloginfo( 'name' ) . ':' . $user->user_login ) . '?secret=' . $secret . '&issuer=' . rawurlencode( get_bloginfo( 'name' ) );
	}
}
