<?php
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Chunked, scheduled scanning. Each chunk respects a time budget so scans
 * never spike CPU or time out on cheap hosting.
 */
class SiteShield_Scanner {
	const STATE = 'siteshield_scan_state';
	const RESULT = 'siteshield_scan_result';

	public static function init() {
		add_action( 'siteshield_scan_chunk', array( __CLASS__, 'run_chunk' ) );
		add_filter( 'wp_handle_upload', array( __CLASS__, 'scan_upload' ) );
	}

	/** Findings that need action (info-kind notes are NOT counted as issues). */
	public static function actionable( $findings ) {
		return array_values( array_filter( (array) $findings, static function ( $f ) {
			return 'info' !== ( $f['kind'] ?? '' );
		} ) );
	}
	public static function info_notes( $findings ) {
		return array_values( array_filter( (array) $findings, static function ( $f ) {
			return 'info' === ( $f['kind'] ?? '' );
		} ) );
	}
	/** Open actionable findings from the last scan (single source for badge/banner/score). */
	public static function open_findings() {
		$scan = get_option( self::RESULT );
		return is_array( $scan ) ? self::actionable( $scan['findings'] ?? array() ) : array();
	}
	/** One-line breakdown, e.g. "PHP file in uploads — wp-content/uploads/x.php; +2 more". */
	public static function breakdown( $findings, $max_items = 3, $max_len = 300 ) {
		$parts = array();
		foreach ( array_slice( (array) $findings, 0, $max_items ) as $f ) {
			$parts[] = ( $f['title'] ?? 'Finding' ) . ( ! empty( $f['detail'] ) ? ' — ' . $f['detail'] : '' );
		}
		$extra = count( (array) $findings ) - count( $parts );
		if ( $extra > 0 ) { $parts[] = '+' . $extra . ' more'; }
		$text = implode( '; ', $parts );
		if ( strlen( $text ) > $max_len ) { $text = substr( $text, 0, $max_len - 1 ) . '…'; }
		return $text;
	}
	/** Plain explanation per finding kind: severity, what/why, recommended action. */
	public static function explain( $kind ) {
		$map = array(
			'info' => array( 'Info', 'A check could not run, so this part of the scan is incomplete. It is not malware.', 'Re-run the scan when the site can reach wordpress.org.' ),
			'core_missing' => array( 'High', 'A WordPress core file is missing. This can break the site and may mean files were tampered with.', 'Repair to official to restore the original file.' ),
			'core_modified' => array( 'High', 'A WordPress core file differs from the official release. Attackers often hide code in core files.', 'Repair to official (a backup copy is kept). If you edited it yourself, review first.' ),
			'unknown_php' => array( 'High', 'A PHP file sits in a core folder but is not part of WordPress. Backdoors are commonly hidden this way.', 'Quarantine it if you do not recognise it.' ),
			'php_in_uploads' => array( 'Critical', 'Executable PHP code was found in the uploads folder, where only media should live. This is a common backdoor location.', 'Quarantine it unless you put it there yourself.' ),
			'db_script' => array( 'High', 'Script-like code was found inside post/option content. Injected scripts can redirect visitors or steal data.', 'Clean removes only the injected fragment (original backed up first).' ),
			'code_suspicious' => array( 'High', 'Suspicious code pattern inside a plugin/theme file. Legitimate plugins rarely use this; backdoors often do.', 'Review the file. Quarantine only if you do not recognise it — quarantine is reversible (restore in Malware Scanner). Never auto-delete on a pattern alone.' ),
			'config_suspicious' => array( 'High', 'Suspicious code in wp-config.php or .htaccess. Attackers hide persistence here.', 'Review the flagged line. Restore from a clean backup or remove the injected line manually.' ),
			'hidden_link' => array( 'Review', 'Hidden links in content are a classic SEO-spam injection.', 'Open the post, remove the hidden links, or Clean if it is script-like.' ),
			'spam_page' => array( 'Review', 'Content matches common spam-page keywords (pharma/gambling). May be injected SEO spam.', 'Review the post; delete if you did not publish it.' ),
			'rogue_admin' => array( 'Review', 'An administrator account has never recorded a login. It may be forgotten — or planted.', 'Confirm you recognise this admin. Remove it if not.' ),
			'db_redirect' => array( 'Critical', 'Your site URL option points to a different domain, which can hijack the whole site.', 'Check Settings → General immediately and fix the URL if it is wrong.' ),
		);
		return $map[ $kind ] ?? array( 'Review', 'Flagged by the scan as suspicious.', 'Review the detail below, then use the action button.' );
	}

	/** Confidence per kind: pattern strength, shown with every finding. */
	public static function confidence( $kind ) {
		$map = array(
			'php_in_uploads' => 'High', 'core_modified' => 'High', 'core_missing' => 'High',
			'db_redirect' => 'High', 'unknown_php' => 'Medium', 'db_script' => 'Medium',
			'code_suspicious' => 'Medium', 'config_suspicious' => 'Medium',
			'hidden_link' => 'Medium', 'spam_page' => 'Low', 'rogue_admin' => 'Low', 'info' => '—',
		);
		return $map[ $kind ] ?? 'Medium';
	}
	public static function start_scan( $source = 'manual', $mode = 'full' ) {
		$state = array( 'started' => time(), 'source' => $source, 'mode' => 'quick' === $mode ? 'quick' : 'full', 'stage' => 'core', 'offset' => 0, 'findings' => array(), 'checked' => 0 );
		update_option( self::STATE, $state, false );
		SiteShield_Log::add( 'scan', 'info', 'Malware scan started (' . $source . ').' );
		self::run_chunk();
		return $state;
	}

	public static function run_chunk() {
		$state = get_option( self::STATE );
		if ( ! is_array( $state ) || empty( $state['stage'] ) || 'done' === $state['stage'] ) { return; }
		$deadline = microtime( true ) + 8; // 8s budget per chunk.
		while ( microtime( true ) < $deadline && 'done' !== $state['stage'] ) {
			switch ( $state['stage'] ) {
				case 'core': $state = self::stage_core( $state ); break;
				case 'code': $state = self::stage_code( $state, $deadline ); break;
				case 'uploads': $state = self::stage_uploads( $state, $deadline ); break;
				case 'db': $state = self::stage_db( $state ); break;
				case 'content': $state = self::stage_content( $state ); break;
				default: $state['stage'] = 'done';
			}
			if ( ! empty( $state['chunk_pause'] ) ) { unset( $state['chunk_pause'] ); break; }
		}
		if ( 'done' === $state['stage'] ) {
			$result = array( 'finished' => time(), 'started' => $state['started'], 'checked' => $state['checked'], 'findings' => $state['findings'], 'mode' => $state['mode'] ?? 'full', 'source' => $state['source'] ?? 'manual' );
			update_option( self::RESULT, $result, false );
		delete_transient( 'ss_badges' ); if ( class_exists( 'SiteShield_Score' ) ) { SiteShield_Score::invalidate(); }
			$history = (array) get_option( 'siteshield_scan_history', array() );
			array_unshift( $history, array(
				'finished' => $result['finished'], 'mode' => $result['mode'], 'source' => $result['source'],
				'checked' => $result['checked'], 'findings' => count( self::actionable( $result['findings'] ) ),
				'info' => count( self::info_notes( $result['findings'] ) ),
			) );
			update_option( 'siteshield_scan_history', array_slice( $history, 0, 20 ), false );
			delete_option( self::STATE );
			$actionable = self::actionable( $state['findings'] );
			$info = self::info_notes( $state['findings'] );
			$n = count( $actionable );
			$breakdown = $n ? self::breakdown( $actionable ) : '';
			SiteShield_Log::add( 'scan', $n ? 'alert' : 'info',
				'Malware scan finished: ' . $n . ' finding(s), ' . $state['checked'] . ' items checked.'
				. ( $breakdown ? ' ' . $breakdown : '' )
				. ( $info ? ' (' . count( $info ) . ' info note(s): ' . self::breakdown( $info, 1, 140 ) . ')' : '' ) );
			if ( $n ) {
				$lines = array();
				foreach ( $actionable as $f ) {
					list( $sev ) = self::explain( $f['kind'] ?? '' );
					$lines[] = '- [' . $sev . '] ' . ( $f['title'] ?? 'Finding' ) . ( ! empty( $f['detail'] ) ? ' — ' . $f['detail'] : '' );
				}
				$review_url = admin_url( 'admin.php?page=siteshield&tab=malware#ss-findings' );
				SiteShield_Alerts::notify(
					'Scan found ' . $n . ' issue(s): ' . self::breakdown( $actionable, 1, 120 ),
					"Scan findings breakdown:\n" . implode( "\n", $lines )
						. "\n\nReview and clean here: " . $review_url
						. "\n(Open SiteShield → Malware tab → Scan findings.)"
				);
			}
		} else {
			update_option( self::STATE, $state, false );
			if ( ! wp_next_scheduled( 'siteshield_scan_chunk' ) ) { wp_schedule_single_event( time() + 20, 'siteshield_scan_chunk' ); }
		}
	}

	private static function stage_core( $state ) {
		global $wp_version;
		$locale = get_locale();
		$url = 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $wp_version ) . '&locale=' . rawurlencode( $locale );
		$r = wp_remote_get( $url, array( 'timeout' => 15 ) );
		if ( is_wp_error( $r ) ) {
			$state['findings'][] = array( 'kind' => 'info', 'title' => 'Core checksum check skipped', 'detail' => 'Could not reach api.wordpress.org: ' . $r->get_error_message() );
		} else {
			$data = json_decode( wp_remote_retrieve_body( $r ), true );
			$checksums = $data['checksums'] ?? array();
			foreach ( $checksums as $file => $md5 ) {
				if ( 0 === strpos( $file, 'wp-content/' ) ) { continue; }
				$path = ABSPATH . $file;
				$state['checked']++;
				if ( ! file_exists( $path ) ) {
					$state['findings'][] = array( 'kind' => 'core_missing', 'title' => 'Missing core file', 'detail' => $file, 'file' => $file );
				} elseif ( md5_file( $path ) !== $md5 ) {
					$state['findings'][] = array( 'kind' => 'core_modified', 'title' => 'Modified core file', 'detail' => $file . ' differs from the official WordPress ' . $wp_version . ' release.', 'file' => $file );
				}
			}
			// Unknown PHP in wp-admin / wp-includes root.
			foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
				foreach ( glob( ABSPATH . $dir . '/*.php' ) ?: array() as $f ) {
					$rel = $dir . '/' . basename( $f );
					if ( ! isset( $checksums[ $rel ] ) ) {
						$state['findings'][] = array( 'kind' => 'unknown_php', 'title' => 'Unknown PHP file in core folder', 'detail' => $rel, 'file' => $rel );
					}
				}
			}
		}
		$state['stage'] = ( 'quick' === ( $state['mode'] ?? 'full' ) ) ? 'uploads' : 'code';
		$state['offset'] = 0;
		return $state;
	}

	/** Plugin/theme PHP + wp-config/.htaccess pattern scan (chunked). */
	private static function stage_code( $state, $deadline ) {
		$files = get_transient( 'ss_code_list' );
		if ( false === $files ) {
			$files = array();
			foreach ( array( 'wp-config.php', '.htaccess' ) as $f ) {
				if ( file_exists( ABSPATH . $f ) ) { $files[] = ABSPATH . $f; }
			}
			foreach ( array( WP_PLUGIN_DIR, get_theme_root() ) as $base ) {
				if ( ! is_dir( $base ) ) { continue; }
				$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ) );
				foreach ( $it as $f ) {
					if ( ! $f->isFile() ) { continue; }
					$path = $f->getPathname();
					if ( false !== strpos( $path, DIRECTORY_SEPARATOR . 'siteshield' . DIRECTORY_SEPARATOR ) ) { continue; }
					if ( preg_match( '/\.(php|phtml)$/i', $path ) && $f->getSize() < 1048576 ) {
						$files[] = $path;
						if ( count( $files ) > 8000 ) { break 2; }
					}
				}
			}
			set_transient( 'ss_code_list', $files, 900 );
		}
		$patterns = array(
			'eval of decoded/request data' => '/eval\s*\(\s*(base64_decode|gzinflate|str_rot13|\$_(GET|POST|REQUEST|COOKIE))/i',
			'assert of request data' => '/assert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',
			'shell command from request' => '/(shell_exec|passthru|popen|proc_open|system|exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/i',
			'include of request data' => '/(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)/i',
			'preg_replace /e modifier' => "/preg_replace\\s*\\(\\s*['\"][^'\"]*\\/e['\"]/i",
			'create_function' => '/create_function\s*\(/i',
			'file write from request' => '/file_put_contents\s*\([^,]+,\s*\$_(GET|POST|REQUEST)/i',
			'auto_prepend injection' => '/auto_prepend_file/i',
		);
		$i = (int) $state['offset'];
		while ( $i < count( $files ) && microtime( true ) < $deadline ) {
			$f = $files[ $i ]; $i++; $state['checked']++;
			if ( ! file_exists( $f ) ) { continue; }
			$content = (string) file_get_contents( $f, false, null, 0, 1048576 );
			$rel = str_replace( ABSPATH, '', $f );
			$is_config = in_array( $rel, array( 'wp-config.php', '.htaccess' ), true );
			foreach ( $patterns as $label => $re ) {
				if ( $is_config && 'auto_prepend injection' !== $label && 'wp-config.php' !== $rel ) { continue; }
				if ( preg_match( $re, $content ) ) {
					$state['findings'][] = array(
						'kind' => $is_config ? 'config_suspicious' : 'code_suspicious',
						'title' => ( $is_config ? 'Suspicious code in config file' : 'Suspicious code in plugin/theme file' ),
						'detail' => $rel . ' — pattern: ' . $label,
						'file' => $rel,
					);
					break; // One finding per file.
				}
			}
			// .htaccess handler tricks.
			if ( '.htaccess' === $rel && preg_match( '/(AddHandler|AddType)\s+.*php/i', $content ) ) {
				$state['findings'][] = array( 'kind' => 'config_suspicious', 'title' => 'Suspicious .htaccess handler', 'detail' => '.htaccess forces PHP handling — review every SiteShield block vs unknown lines.', 'file' => '.htaccess' );
			}
		}
		$state['offset'] = $i;
		if ( $i >= count( $files ) ) { delete_transient( 'ss_code_list' ); $state['stage'] = 'uploads'; $state['offset'] = 0; }
		else { $state['chunk_pause'] = true; }
		return $state;
	}

	private static function stage_uploads( $state, $deadline ) {
		$up = wp_upload_dir();
		$files = get_transient( 'ss_upload_list' );
		if ( false === $files ) {
			$files = array();
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $up['basedir'], FilesystemIterator::SKIP_DOTS ) );
			foreach ( $it as $f ) { if ( $f->isFile() ) { $files[] = $f->getPathname(); if ( count( $files ) > 20000 ) { break; } } }
			set_transient( 'ss_upload_list', $files, 600 );
		}
		$i = (int) $state['offset'];
		while ( $i < count( $files ) && microtime( true ) < $deadline ) {
			$f = $files[ $i ]; $i++; $state['checked']++;
			if ( preg_match( '/\.(php\d*|phtml|phar)$/i', $f ) ) {
				$state['findings'][] = array( 'kind' => 'php_in_uploads', 'title' => 'PHP file in uploads', 'detail' => str_replace( ABSPATH, '', $f ), 'file' => str_replace( ABSPATH, '', $f ) );
			} elseif ( preg_match( '/\.(jpe?g|png|gif|webp|txt)$/i', $f ) && filesize( $f ) < 1048576 ) {
				$head = (string) file_get_contents( $f, false, null, 0, 4096 );
				if ( false !== strpos( $head, '<?php' ) || preg_match( '/eval\s*\(\s*base64_decode/i', $head ) ) {
					$state['findings'][] = array( 'kind' => 'php_in_uploads', 'title' => 'Suspicious code inside upload', 'detail' => str_replace( ABSPATH, '', $f ), 'file' => str_replace( ABSPATH, '', $f ) );
				}
			}
		}
		$state['offset'] = $i;
		if ( $i >= count( $files ) ) { delete_transient( 'ss_upload_list' ); $state['stage'] = 'db'; }
		else { $state['chunk_pause'] = true; }
		return $state;
	}

	public static function db_findings() {
		global $wpdb;
		$out = array();
		$rows = $wpdb->get_results( "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_status IN ('publish','draft','private') AND (post_content LIKE '%<script%' OR post_content LIKE '%eval(%' OR post_content LIKE '%base64_decode%' OR post_content LIKE '%document.location%') LIMIT 50" );
		foreach ( $rows as $row ) {
			$out[] = array( 'kind' => 'db_script', 'title' => 'Injected script in a post', 'detail' => '"' . $row->post_title . '" (ID ' . $row->ID . ') contains script-like code.', 'post_id' => (int) $row->ID );
		}
		$opts = $wpdb->get_results( "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name IN ('siteurl','home') OR (autoload='yes' AND (option_value LIKE '%<script%' OR option_value LIKE '%eval(%')) LIMIT 20" );
		foreach ( $opts as $o ) {
			if ( in_array( $o->option_name, array( 'siteurl', 'home' ), true ) ) {
				if ( wp_parse_url( $o->option_value, PHP_URL_HOST ) !== wp_parse_url( home_url( '/' ), PHP_URL_HOST ) ) {
					$out[] = array( 'kind' => 'db_redirect', 'title' => 'Site URL option looks redirected', 'detail' => $o->option_name . ' = ' . $o->option_value, 'option' => $o->option_name );
				}
			} else {
				$out[] = array( 'kind' => 'db_script', 'title' => 'Script-like code in option', 'detail' => $o->option_name, 'option' => $o->option_name );
			}
		}
		// Hidden links (SEO spam).
		$rows = $wpdb->get_results( "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_status IN ('publish','draft') AND (post_content LIKE '%display:none%' OR post_content LIKE '%display: none%' OR post_content LIKE '%visibility:hidden%' OR post_content LIKE '%font-size:0%') AND post_content LIKE '%href=%' LIMIT 30" );
		foreach ( $rows as $row ) {
			$out[] = array( 'kind' => 'hidden_link', 'title' => 'Hidden link in content', 'detail' => '"' . $row->post_title . '" (ID ' . $row->ID . ') contains hidden link markup.', 'post_id' => (int) $row->ID );
		}
		// Spam pages.
		$rows = $wpdb->get_results( "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_status='publish' AND (post_title LIKE '%viagra%' OR post_title LIKE '%cialis%' OR post_title LIKE '%casino bonus%' OR post_content LIKE '%buy viagra%' OR post_content LIKE '%online pharmacy%') LIMIT 30" );
		foreach ( $rows as $row ) {
			$out[] = array( 'kind' => 'spam_page', 'title' => 'Possible spam page', 'detail' => '"' . $row->post_title . '" (ID ' . $row->ID . ') matches spam-page keywords.', 'post_id' => (int) $row->ID );
		}
		// Rogue-admin review (low confidence, never auto-action).
		foreach ( get_users( array( 'role' => 'administrator' ) ) as $a ) {
			if ( ! get_user_meta( $a->ID, 'siteshield_last_login', true ) && get_current_user_id() !== $a->ID ) {
				$out[] = array( 'kind' => 'rogue_admin', 'title' => 'Administrator never recorded logging in', 'detail' => $a->user_login . ' (' . $a->user_email . ') — confirm you recognise this account.', 'user_id' => $a->ID );
			}
		}
		return $out;
	}
	private static function stage_db( $state ) {
		$state['findings'] = array_merge( $state['findings'], self::db_findings() );
		$state['checked'] += 50;
		$state['stage'] = 'content';
		return $state;
	}
	private static function stage_content( $state ) {
		self::content_check( true );
		$state['stage'] = 'done';
		return $state;
	}

	/**
	 * Clean an injected script from a post: back up original first, remove
	 * only script/iframe/eval-like fragments, rescan, log. Refuse if the
	 * result would empty the post (unsafe to guess).
	 */
	public static function clean_post( $post_id ) {
		$post = get_post( $post_id );
		if ( ! $post ) { return new WP_Error( 'ss_clean', 'Post not found.' ); }
		$original = $post->post_content;
		$cleaned = preg_replace( '#<script\b[^>]*>.*?</script\s*>#is', '', $original );
		$cleaned = preg_replace( '#<iframe\b[^>]*>.*?</iframe\s*>#is', '', $cleaned );
		$cleaned = preg_replace( '/eval\s*\([^)]*\)\s*;?/i', '', $cleaned );
		$cleaned = preg_replace( '/document\.location\s*=\s*[^;]+;?/i', '', $cleaned );
		if ( trim( wp_strip_all_tags( $cleaned ) ) === '' && trim( wp_strip_all_tags( $original ) ) !== '' ) {
			return new WP_Error( 'ss_clean', 'Cleaning would empty this post, so SiteShield refused. Review it manually.' );
		}
		if ( $cleaned === $original ) { return new WP_Error( 'ss_clean', 'No removable injected fragment found. Review manually.' ); }
		update_post_meta( $post_id, '_ss_backup_content_' . time(), $original );
		$r = wp_update_post( array( 'ID' => $post_id, 'post_content' => $cleaned ), true );
		if ( is_wp_error( $r ) ) { return $r; }
		$still = preg_match( '/<script|eval\s*\(|document\.location/i', $cleaned );
		SiteShield_Log::add( 'scan', 'warn', 'Cleaned injected script from post ID ' . $post_id . ' (original backed up in post meta). Rescan: ' . ( $still ? 'still suspicious' : 'clean' ) . '.' );
		self::drop_finding( 'db_script', $post_id );
		return true;
	}
	private static function drop_finding( $kind, $post_id ) {
		$result = get_option( self::RESULT );
		if ( is_array( $result ) && ! empty( $result['findings'] ) ) {
			$result['findings'] = array_values( array_filter( $result['findings'], static function ( $f ) use ( $kind, $post_id ) {
				return ! ( ( $f['kind'] ?? '' ) === $kind && (int) ( $f['post_id'] ?? 0 ) === (int) $post_id );
			} ) );
			update_option( self::RESULT, $result, false );
		}
	}
	public static function quarantine_file( $rel ) {
		$path = ABSPATH . ltrim( $rel, '/' );
		if ( ! file_exists( $path ) || false !== strpos( $rel, '..' ) ) { return new WP_Error( 'ss_q', 'File not found.' ); }
		$up = wp_upload_dir();
		$dir = trailingslashit( $up['basedir'] ) . 'siteshield-quarantine';
		wp_mkdir_p( $dir );
		if ( ! file_exists( $dir . '/.htaccess' ) ) { file_put_contents( $dir . '/.htaccess', "Require all denied\n" ); }
		$dest = $dir . '/' . time() . '-' . basename( $path ) . '.quarantined';
		if ( ! @rename( $path, $dest ) ) { return new WP_Error( 'ss_q', 'Could not move file (permissions).' ); }
		$registry = (array) get_option( 'siteshield_quarantine', array() );
		$id = md5( $dest );
		$registry[ $id ] = array( 'original' => $rel, 'stored' => basename( $dest ), 'ts' => time(), 'by' => wp_get_current_user()->user_login );
		update_option( 'siteshield_quarantine', $registry, false );
		SiteShield_Log::add( 'scan', 'warn', 'Quarantined file: ' . $rel . ' (restore available in Malware Scanner).' );
		return true;
	}
	public static function quarantine_list() {
		$registry = (array) get_option( 'siteshield_quarantine', array() );
		$up = wp_upload_dir();
		$dir = trailingslashit( $up['basedir'] ) . 'siteshield-quarantine';
		$out = array();
		foreach ( $registry as $id => $item ) {
			$item['id'] = $id;
			$item['exists'] = file_exists( $dir . '/' . $item['stored'] );
			$out[] = $item;
		}
		return $out;
	}
	public static function restore_quarantine( $id ) {
		$registry = (array) get_option( 'siteshield_quarantine', array() );
		if ( empty( $registry[ $id ] ) ) { return new WP_Error( 'ss_qr', 'Quarantine item not found.' ); }
		$item = $registry[ $id ];
		$up = wp_upload_dir();
		$src = trailingslashit( $up['basedir'] ) . 'siteshield-quarantine/' . basename( $item['stored'] );
		$dest = ABSPATH . ltrim( $item['original'], '/' );
		if ( false !== strpos( $item['original'], '..' ) ) { return new WP_Error( 'ss_qr', 'Bad original path.' ); }
		if ( ! file_exists( $src ) ) { return new WP_Error( 'ss_qr', 'Quarantined file is missing on disk.' ); }
		wp_mkdir_p( dirname( $dest ) );
		if ( file_exists( $dest ) ) { @copy( $dest, $dest . '.ss-before-restore' ); }
		if ( ! @rename( $src, $dest ) ) { return new WP_Error( 'ss_qr', 'Could not restore (permissions).' ); }
		unset( $registry[ $id ] );
		update_option( 'siteshield_quarantine', $registry, false );
		SiteShield_Log::add( 'scan', 'warn', 'Restored quarantined file to: ' . $item['original'] );
		return true;
	}
	public static function delete_quarantine( $id ) {
		$registry = (array) get_option( 'siteshield_quarantine', array() );
		if ( empty( $registry[ $id ] ) ) { return new WP_Error( 'ss_qd', 'Quarantine item not found.' ); }
		$up = wp_upload_dir();
		$src = trailingslashit( $up['basedir'] ) . 'siteshield-quarantine/' . basename( $registry[ $id ]['stored'] );
		if ( file_exists( $src ) && ! @unlink( $src ) ) { return new WP_Error( 'ss_qd', 'Could not delete quarantined file (permissions).' ); }
		$original = $registry[ $id ]['original'];
		unset( $registry[ $id ] );
		update_option( 'siteshield_quarantine', $registry, false );
		SiteShield_Log::add( 'scan', 'warn', 'Permanently deleted quarantined file (was: ' . $original . ').' );
		return true;
	}
	public static function delete_file( $rel ) {
		$path = ABSPATH . ltrim( $rel, '/' );
		if ( false !== strpos( $rel, '..' ) || ! file_exists( $path ) ) { return new WP_Error( 'ss_d', 'File not found.' ); }
		if ( ! @unlink( $path ) ) { return new WP_Error( 'ss_d', 'Could not delete (permissions).' ); }
		SiteShield_Log::add( 'scan', 'warn', 'Deleted file: ' . $rel );
		return true;
	}
	/** Repair a modified core file from the official release zip. */
	public static function repair_core_file( $rel ) {
		global $wp_version;
		if ( false !== strpos( $rel, '..' ) ) { return new WP_Error( 'ss_r', 'Bad path.' ); }
		$url = 'https://wordpress.org/wordpress-' . $wp_version . '.zip';
		$tmp = download_url( $url, 60 );
		if ( is_wp_error( $tmp ) ) { return $tmp; }
		$zip = new ZipArchive();
		if ( true !== $zip->open( $tmp ) ) { @unlink( $tmp ); return new WP_Error( 'ss_r', 'Could not open WordPress zip.' ); }
		$content = $zip->getFromName( 'wordpress/' . $rel );
		$zip->close(); @unlink( $tmp );
		if ( false === $content ) { return new WP_Error( 'ss_r', 'File not in official release.' ); }
		$dest = ABSPATH . $rel;
		if ( file_exists( $dest ) ) { @copy( $dest, $dest . '.ss-backup' ); }
		wp_mkdir_p( dirname( $dest ) );
		if ( false === file_put_contents( $dest, $content ) ) { return new WP_Error( 'ss_r', 'Could not write repaired file.' ); }
		SiteShield_Log::add( 'scan', 'warn', 'Repaired core file to official original: ' . $rel );
		return true;
	}

	public static function scan_upload( $upload ) {
		if ( ! SiteShield_Settings::get( 'scan_on_upload' ) || empty( $upload['file'] ) ) { return $upload; }
		$f = $upload['file'];
		$suspicious = preg_match( '/\.(php\d*|phtml|phar)$/i', $f );
		if ( ! $suspicious && filesize( $f ) < 1048576 ) {
			$head = (string) file_get_contents( $f, false, null, 0, 8192 );
			$suspicious = (bool) preg_match( '/<\?php|eval\s*\(\s*base64_decode/i', $head ) && ! preg_match( '/\.(txt|md)$/i', $f );
		}
		if ( $suspicious ) {
			@unlink( $f );
			SiteShield_Alerts::notify( 'Malicious upload blocked', 'Upload "' . basename( $f ) . '" contained executable code and was deleted.' );
			return array( 'error' => __( 'Upload blocked by SiteShield: executable code detected.', 'siteshield' ) );
		}
		return $upload;
	}

	/* ---------- Content integrity / defacement ---------- */
	public static function monitored_posts() {
		$ids = array();
		$front = (int) get_option( 'page_on_front' );
		if ( $front ) { $ids[] = $front; }
		foreach ( (array) SiteShield_Settings::get( 'monitor_pages', array() ) as $id ) { $ids[] = (int) $id; }
		if ( ! $ids ) {
			$latest = get_posts( array( 'numberposts' => 1, 'post_status' => 'publish' ) );
			if ( $latest ) { $ids[] = $latest[0]->ID; }
		}
		return array_values( array_unique( array_filter( $ids ) ) );
	}
	private static function content_hash( $post ) {
		return md5( $post->post_title . '|' . $post->post_content . '|' . $post->post_status );
	}
	public static function content_baseline( $approve = false ) {
		$base = get_option( 'siteshield_content_baseline', array() );
		foreach ( self::monitored_posts() as $id ) {
			$p = get_post( $id ); if ( ! $p ) { continue; }
			if ( $approve || ! isset( $base[ $id ] ) ) {
				$base[ $id ] = array( 'hash' => self::content_hash( $p ), 'title' => $p->post_title, 'set' => time() );
			}
		}
		update_option( 'siteshield_content_baseline', $base, false );
		return $base;
	}
	public static function content_check( $alert = true ) {
		$base = self::content_baseline( false );
		$changes = array();
		foreach ( self::monitored_posts() as $id ) {
			$p = get_post( $id ); if ( ! $p || ! isset( $base[ $id ] ) ) { continue; }
			if ( self::content_hash( $p ) !== $base[ $id ]['hash'] ) {
				$changes[] = array( 'post_id' => $id, 'title' => $p->post_title, 'modified' => $p->post_modified );
			}
		}
		update_option( 'siteshield_content_changes', $changes, false );
		if ( $changes && $alert ) {
			SiteShield_Alerts::notify( 'Unexpected content change detected', 'Monitored page(s) changed: ' . implode( ', ', array_column( $changes, 'title' ) ) . '. If this was you, approve it in SiteShield → Malware & Defacement; otherwise restore the previous version.' );
		}
		return $changes;
	}
	public static function restore_previous( $post_id ) {
		$revisions = wp_get_post_revisions( $post_id, array( 'numberposts' => 2 ) );
		if ( count( $revisions ) < 1 ) { return new WP_Error( 'ss_rev', 'No revision available to restore.' ); }
		$rev = array_values( $revisions )[0];
		// If the newest revision equals current content, use the next one.
		$post = get_post( $post_id );
		if ( $post && $rev->post_content === $post->post_content && count( $revisions ) > 1 ) { $rev = array_values( $revisions )[1]; }
		$r = wp_restore_post_revision( $rev->ID );
		if ( ! $r ) { return new WP_Error( 'ss_rev', 'Restore failed.' ); }
		self::content_baseline( true );
		update_option( 'siteshield_content_changes', array(), false );
		SiteShield_Log::add( 'scan', 'warn', 'Restored previous version of post ID ' . $post_id . '.' );
		return true;
	}
}
