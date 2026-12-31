<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

class SiteShield_Util {
	public static function ip() {
		// Only trust proxy headers when the site owner opts in (spoofable otherwise).
		if ( SiteShield_Settings::get( 'trust_proxy_headers' ) ) {
			foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ) as $k ) {
				if ( ! empty( $_SERVER[ $k ] ) ) {
					$parts = explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $k ] ) ) );
					$ip = trim( $parts[0] );
					if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) { return $ip; }
				}
			}
		}
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
	}

	/**
	 * Country code (ISO-2) for the current visitor, or '' when unknown.
	 * Sources, in order: siteshield_country_code filter (provider hook),
	 * Cloudflare CF-IPCountry header, generic X-Country-Code header.
	 * A GeoIP database/provider can be wired via the filter; see test guide.
	 */
	public static function country( $ip = null ) {
		$code = apply_filters( 'siteshield_country_code', '', $ip ?: self::ip() );
		if ( ! $code ) {
			foreach ( array( 'HTTP_CF_IPCOUNTRY', 'HTTP_X_COUNTRY_CODE' ) as $k ) {
				if ( ! empty( $_SERVER[ $k ] ) ) { $code = sanitize_text_field( wp_unslash( $_SERVER[ $k ] ) ); break; }
			}
		}
		$code = strtoupper( substr( preg_replace( '/[^A-Za-z]/', '', (string) $code ), 0, 2 ) );
		return ( 2 === strlen( $code ) && 'XX' !== $code && 'T1' !== $code ) ? $code : '';
	}

	public static function ip_in_list( $ip, $list ) {
		foreach ( (array) $list as $entry ) {
			$entry = trim( (string) $entry );
			if ( '' === $entry ) { continue; }
			if ( $entry === $ip ) { return true; }
			if ( false !== strpos( $entry, '/' ) ) { // CIDR v4/v6
				list( $subnet, $bits ) = array_pad( explode( '/', $entry, 2 ), 2, null );
				$ip_bin = @inet_pton( $ip ); $sub_bin = @inet_pton( trim( $subnet ) );
				if ( false === $ip_bin || false === $sub_bin || strlen( $ip_bin ) !== strlen( $sub_bin ) ) { continue; }
				$bits = (int) $bits; $bytes = intdiv( $bits, 8 ); $rem = $bits % 8;
				if ( $bytes > 0 && substr( $ip_bin, 0, $bytes ) !== substr( $sub_bin, 0, $bytes ) ) { continue; }
				if ( 0 === $rem ) { return true; }
				$mask = chr( 0xFF << ( 8 - $rem ) & 0xFF );
				if ( ( $ip_bin[ $bytes ] & $mask ) === ( $sub_bin[ $bytes ] & $mask ) ) { return true; }
			}
		}
		return false;
	}

	/** Sliding counter in transients; returns count after increment. */
	public static function bump( $key, $window ) {
		$k = 'ss_c_' . md5( $key );
		$v = get_transient( $k );
		$v = false === $v ? 1 : (int) $v + 1;
		set_transient( $k, $v, max( 60, (int) $window ) );
		return $v;
	}
	public static function count( $key ) {
		$v = get_transient( 'ss_c_' . md5( $key ) );
		return false === $v ? 0 : (int) $v;
	}
	public static function reset_counter( $key ) { delete_transient( 'ss_c_' . md5( $key ) ); }

	public static function path() {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		$p = wp_parse_url( $uri, PHP_URL_PATH );
		return $p ? '/' . ltrim( $p, '/' ) : '/';
	}
	public static function is_login_path() {
		$p = self::path();
		return false !== strpos( $p, 'wp-login.php' );
	}
	public static function ago( $ts ) {
		if ( ! $ts ) { return 'never'; }
		return human_time_diff( (int) $ts, time() ) . ' ago';
	}
	public static function countries() {
		return array(
			'LK'=>'Sri Lanka','IN'=>'India','PK'=>'Pakistan','BD'=>'Bangladesh','NP'=>'Nepal','MV'=>'Maldives','AE'=>'UAE','SA'=>'Saudi Arabia','QA'=>'Qatar','KW'=>'Kuwait','OM'=>'Oman','BH'=>'Bahrain','SG'=>'Singapore','MY'=>'Malaysia','TH'=>'Thailand','ID'=>'Indonesia','PH'=>'Philippines','VN'=>'Vietnam','CN'=>'China','HK'=>'Hong Kong','TW'=>'Taiwan','JP'=>'Japan','KR'=>'South Korea','AU'=>'Australia','NZ'=>'New Zealand','GB'=>'United Kingdom','IE'=>'Ireland','US'=>'United States','CA'=>'Canada','MX'=>'Mexico','BR'=>'Brazil','AR'=>'Argentina','CL'=>'Chile','CO'=>'Colombia','PE'=>'Peru','DE'=>'Germany','FR'=>'France','ES'=>'Spain','IT'=>'Italy','NL'=>'Netherlands','BE'=>'Belgium','CH'=>'Switzerland','AT'=>'Austria','SE'=>'Sweden','NO'=>'Norway','DK'=>'Denmark','FI'=>'Finland','PL'=>'Poland','CZ'=>'Czechia','HU'=>'Hungary','RO'=>'Romania','BG'=>'Bulgaria','GR'=>'Greece','PT'=>'Portugal','RU'=>'Russia','UA'=>'Ukraine','BY'=>'Belarus','TR'=>'Türkiye','IL'=>'Israel','EG'=>'Egypt','NG'=>'Nigeria','KE'=>'Kenya','ZA'=>'South Africa','GH'=>'Ghana','MA'=>'Morocco','DZ'=>'Algeria','TN'=>'Tunisia','IR'=>'Iran','IQ'=>'Iraq','AF'=>'Afghanistan','MM'=>'Myanmar','KH'=>'Cambodia','LA'=>'Laos','BT'=>'Bhutan','FJ'=>'Fiji','PG'=>'Papua New Guinea','IS'=>'Iceland','EE'=>'Estonia','LV'=>'Latvia','LT'=>'Lithuania','SK'=>'Slovakia','SI'=>'Slovenia','HR'=>'Croatia','RS'=>'Serbia','BA'=>'Bosnia','AL'=>'Albania','MK'=>'North Macedonia','ME'=>'Montenegro','MD'=>'Moldova','GE'=>'Georgia','AM'=>'Armenia','AZ'=>'Azerbaijan','KZ'=>'Kazakhstan','UZ'=>'Uzbekistan','TM'=>'Turkmenistan','KG'=>'Kyrgyzstan','TJ'=>'Tajikistan','MN'=>'Mongolia','KP'=>'North Korea','CU'=>'Cuba','JM'=>'Jamaica','TT'=>'Trinidad and Tobago','DO'=>'Dominican Republic','PR'=>'Puerto Rico','PA'=>'Panama','CR'=>'Costa Rica','GT'=>'Guatemala','EC'=>'Ecuador','UY'=>'Uruguay','PY'=>'Paraguay','BO'=>'Bolivia','VE'=>'Venezuela','ET'=>'Ethiopia','TZ'=>'Tanzania','UG'=>'Uganda','AO'=>'Angola','ZM'=>'Zambia','ZW'=>'Zimbabwe','MZ'=>'Mozambique','CM'=>'Cameroon','CI'=>"Côte d'Ivoire",'SN'=>'Senegal','ML'=>'Mali','BF'=>'Burkina Faso','NE'=>'Niger','SD'=>'Sudan','LY'=>'Libya','JO'=>'Jordan','LB'=>'Lebanon','SY'=>'Syria','YE'=>'Yemen','CY'=>'Cyprus','MT'=>'Malta','LU'=>'Luxembourg',
		);
	}
}
