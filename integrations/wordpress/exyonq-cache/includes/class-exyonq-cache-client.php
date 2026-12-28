<?php
/**
 * Unix-domain client for the WC3 ExyonQ cache purge socket.
 *
 * @package ExyonQ_Cache
 */

declare(strict_types=1);

if ( ! defined( 'ABSPATH' ) && ! defined( 'EXYONQ_CACHE_TEST_BOOTSTRAP' ) ) {
	exit;
}

/**
 * Speaks WC3 line protocol only. Never shells out to exyonqctl.
 */
final class ExyonQ_Cache_Client {

	public const DEFAULT_CONNECT_TIMEOUT_MS = 200;
	public const DEFAULT_IO_TIMEOUT_MS      = 500;
	public const MAX_REQUEST_BYTES          = 4096;
	public const MAX_RESPONSE_BYTES         = 8192;

	/** @var array<string,int> */
	private array $counters = array(
		'purge_attempt'       => 0,
		'purge_success'       => 0,
		'purge_failure'       => 0,
		'purge_empty'         => 0,
		'purge_fallback_site' => 0,
		'purge_deduplicated'  => 0,
	);

	/** @var string|null In-memory last result (no secrets). */
	private ?string $last_result = null;

	public function is_configured(): bool {
		return $this->socket_path() !== ''
			&& $this->token() !== ''
			&& $this->site_id_decimal() !== '';
	}

	public function socket_path(): string {
		if ( defined( 'EXYONQ_CACHE_PURGE_SOCKET' ) ) {
			return $this->sanitize_socket_path( (string) EXYONQ_CACHE_PURGE_SOCKET );
		}
		// systemd per-unit RuntimeDirectory (exyonq-http / exyonq-sites) and the
		// historical /run/exyonq path. Prefer an existing socket; never guess a
		// path outside /run/exyonq*.
		$candidates = glob( '/run/exyonq*/cache-purge.sock' );
		if ( is_array( $candidates ) ) {
			sort( $candidates );
			$existing = array();
			foreach ( $candidates as $candidate ) {
				$path = $this->sanitize_socket_path( (string) $candidate );
				if ( $path !== '' && file_exists( $path ) ) {
					$existing[] = $path;
				}
			}
			// Several units can publish a purge socket. Prefer the one whose
			// site index names this route instead of whichever sorts first.
			foreach ( $existing as $path ) {
				if ( $this->site_id_from_index_path( $path ) !== '' ) {
					return $path;
				}
			}
			if ( $existing !== array() ) {
				return $existing[0];
			}
		}
		return '/run/exyonq/cache-purge.sock';
	}

	public function token(): string {
		if ( defined( 'EXYONQ_CACHE_PURGE_TOKEN' ) ) {
			$token = (string) EXYONQ_CACHE_PURGE_TOKEN;
			if ( $token !== '' ) {
				return $token;
			}
		}
		return $this->token_from_file();
	}

	/**
	 * Token file written by ExyonQ next to the purge socket (mode 0640).
	 */
	public function token_file(): string {
		if ( defined( 'EXYONQ_CACHE_PURGE_TOKEN_FILE' ) ) {
			return $this->sanitize_socket_path( (string) EXYONQ_CACHE_PURGE_TOKEN_FILE );
		}
		$socket = $this->socket_path();
		return $socket === '' ? '' : dirname( $socket ) . '/cache-purge.token';
	}

	private function token_from_file(): string {
		$path = $this->token_file();
		if ( $path === '' || ! is_readable( $path ) ) {
			return '';
		}
		$token = @file_get_contents( $path );
		if ( ! is_string( $token ) ) {
			return '';
		}
		$token = trim( $token );
		if ( ! preg_match( '/^[A-Za-z0-9._~+\-]{1,256}$/D', $token ) ) {
			return '';
		}
		return $token;
	}

	/**
	 * ExyonQ site_id for the WC3 line, as a validated decimal string.
	 *
	 * site_id is a full u64 (stable hash of the route name) and does NOT fit
	 * PHP_INT_MAX on half the route-name space. Carry it as a string and emit
	 * it with %s — the server parses it as u64. Only decimal digits, non-zero,
	 * and <= u64 max are accepted.
	 */
	public function site_id(): string {
		if ( ! defined( 'EXYONQ_CACHE_SITE_ID' ) ) {
			return '';
		}
		$raw = EXYONQ_CACHE_SITE_ID;
		if ( is_int( $raw ) ) {
			return $raw > 0 ? (string) $raw : '';
		}
		if ( ! is_string( $raw ) || ! preg_match( '/^[1-9][0-9]{0,19}$/', $raw ) ) {
			return '';
		}
		// 20-digit values need the u64 bound check (string compare, no int overflow).
		if ( strlen( $raw ) === 20 && $raw > '18446744073709551615' ) {
			return '';
		}
		return $raw;
	}

	/**
	 * Site id actually published by ExyonQ for this route.
	 *
	 * `<socket>.sites` is authoritative: it contains the runtime u64 and avoids
	 * a stale wp-config constant after a route rename or server upgrade. The
	 * constant remains a fallback for standalone/test deployments.
	 */
	public function site_id_decimal(): string {
		$indexed = $this->site_id_from_index();
		if ( $indexed !== '' ) {
			return $indexed;
		}
		return $this->site_id();
	}

	public function route_name(): string {
		if ( defined( 'EXYONQ_CACHE_ROUTE' ) ) {
			$route = (string) EXYONQ_CACHE_ROUTE;
			if ( preg_match( '/^[A-Za-z0-9._:\-]{1,64}$/D', $route ) ) {
				return $route;
			}
		}
		return 'wordpress';
	}

	/**
	 * Read `route-name<TAB>u64-site-id` from `<socket>.sites`, if present.
	 */
	public function site_id_from_index(): string {
		return $this->site_id_from_index_path( $this->socket_path() );
	}

	private function site_id_from_index_path( string $socket ): string {
		if ( $socket === '' ) {
			return '';
		}
		$path = $socket . '.sites';
		if ( ! is_readable( $path ) ) {
			return '';
		}
		$raw = @file_get_contents( $path );
		if ( ! is_string( $raw ) ) {
			return '';
		}
		$route = $this->route_name();
		foreach ( preg_split( '/\R/', $raw ) ?: array() as $line ) {
			$parts = explode( "\t", trim( $line ), 2 );
			if ( count( $parts ) !== 2 || $parts[0] !== $route ) {
				continue;
			}
			$id = $parts[1];
			if ( ! preg_match( '/^[1-9][0-9]{0,19}$/D', $id ) ) {
				return '';
			}
			if ( strlen( $id ) === 20 && $id > '18446744073709551615' ) {
				return '';
			}
			return $id;
		}
		return '';
	}

	/**
	 * @return array{ok:bool,error?:string,purged_entries?:int,purged_bytes?:int,command?:string}
	 */
	public function purge_url( string $scheme, string $host, string $path, string $query = '' ): array {
		$scheme = strtolower( trim( $scheme ) );
		$host   = strtolower( trim( $host ) );
		$path   = $this->normalize_path( $path );
		$query  = trim( $query );

		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return $this->fail( 'invalid_url' );
		}
		if ( $host === '' || str_contains( $host, '/' ) || str_contains( $host, '?' ) ) {
			return $this->fail( 'invalid_url' );
		}
		if ( $path === '' || ! str_starts_with( $path, '/' ) || str_contains( $path, '..' ) ) {
			return $this->fail( 'invalid_url' );
		}

		$site = $this->site_id_decimal();
		$tok  = $this->token();
		if ( $query === '' ) {
			$line = sprintf( 'purge url %s %s %s %s %s', $site, $scheme, $host, $path, $tok );
		} else {
			$line = sprintf( 'purge url %s %s %s %s %s %s', $site, $scheme, $host, $path, $query, $tok );
		}
		return $this->send_line( $line );
	}

	/**
	 * @return array{ok:bool,error?:string,purged_entries?:int,purged_bytes?:int,command?:string}
	 */
	public function purge_site(): array {
		$line = sprintf( 'purge site %s %s', $this->site_id_decimal(), $this->token() );
		return $this->send_line( $line );
	}

	public function note_fallback_site(): void {
		$this->bump( 'purge_fallback_site' );
	}

	/**
	 * @return array{ok:bool,error?:string,purged_entries?:int,purged_bytes?:int,command?:string}
	 */
	public function purge_generation( int $generation ): array {
		if ( $generation < 0 ) {
			return $this->fail( 'invalid_generation' );
		}
		$line = sprintf( 'purge generation %s %d %s', $this->site_id_decimal(), $generation, $this->token() );
		return $this->send_line( $line );
	}

	public function note_deduplicated(): void {
		$this->bump( 'purge_deduplicated' );
	}

	/**
	 * @return array<string,int>
	 */
	public function counters(): array {
		return $this->counters;
	}

	public function last_result(): ?string {
		return $this->last_result;
	}

	/**
	 * Non-secret diagnostic snapshot for the admin page / WP-CLI.
	 *
	 * @return array<string,bool|string>
	 */
	public function public_status(): array {
		$socket = $this->socket_path();
		return array(
			'route'              => $this->route_name(),
			'socket'             => $socket,
			'socket_present'     => $socket !== '' && file_exists( $socket ),
			'token_present'      => $this->token() !== '',
			'token_file'         => $this->token_file(),
			'site_id'            => $this->site_id_decimal(),
			'site_index_present' => $socket !== '' && is_readable( $socket . '.sites' ),
			'configured'         => $this->is_configured(),
		);
	}

	/**
	 * Diagnostic reachability probe (does not log token).
	 *
	 * @return array{configured:bool,reachable:bool,auth:string,error?:string}
	 */
	public function status_probe(): array {
		if ( ! $this->is_configured() ) {
			return array(
				'configured' => false,
				'reachable'  => false,
				'auth'       => 'unknown',
				'error'      => 'configuration_missing',
			);
		}
		// Auth probe without clearing the live generation (purge gen 0 is typically empty).
		$result = $this->purge_generation( 0 );
		if ( ! empty( $result['ok'] ) ) {
			return array(
				'configured' => true,
				'reachable'  => true,
				'auth'       => 'accepted',
			);
		}
		$err = $result['error'] ?? 'unknown';
		$auth = ( $err === 'unauthenticated' ) ? 'rejected' : 'unknown';
		$reachable = ! in_array( $err, array( 'socket_missing', 'connect_failed', 'timeout' ), true );
		return array(
			'configured' => true,
			'reachable'  => $reachable,
			'auth'       => $auth,
			'error'      => $err,
		);
	}

	/**
	 * @return array{ok:bool,error?:string,purged_entries?:int,purged_bytes?:int,command?:string}
	 */
	private function send_line( string $line ): array {
		$this->bump( 'purge_attempt' );

		if ( ! $this->is_configured() ) {
			return $this->fail( 'configuration_missing' );
		}
		if ( strlen( $line ) + 1 > self::MAX_REQUEST_BYTES ) {
			return $this->fail( 'request_too_large' );
		}

		$path = $this->socket_path();
		if ( $path === '' || ! file_exists( $path ) ) {
			return $this->fail( 'socket_missing' );
		}

		$errno  = 0;
		$errstr = '';
		$timeout_s = self::DEFAULT_CONNECT_TIMEOUT_MS / 1000.0;
		$sock = @stream_socket_client(
			'unix://' . $path,
			$errno,
			$errstr,
			$timeout_s,
			STREAM_CLIENT_CONNECT
		);
		if ( ! is_resource( $sock ) ) {
			return $this->fail( 'connect_failed' );
		}

		$io_s = self::DEFAULT_IO_TIMEOUT_MS / 1000.0;
		stream_set_timeout( $sock, (int) floor( $io_s ), (int) ( ( $io_s - floor( $io_s ) ) * 1_000_000 ) );
		stream_set_blocking( $sock, true );

		$payload = $line . "\n";
		$written = @fwrite( $sock, $payload );
		if ( $written === false || $written < strlen( $payload ) ) {
			fclose( $sock );
			return $this->fail( 'write_failed' );
		}

		$response = '';
		while ( strlen( $response ) < self::MAX_RESPONSE_BYTES ) {
			$chunk = @fread( $sock, 1024 );
			if ( $chunk === false || $chunk === '' ) {
				$meta = stream_get_meta_data( $sock );
				if ( ! empty( $meta['timed_out'] ) ) {
					fclose( $sock );
					return $this->fail( 'timeout' );
				}
				break;
			}
			$response .= $chunk;
			if ( str_contains( $response, "\n" ) ) {
				break;
			}
		}
		fclose( $sock );

		if ( strlen( $response ) >= self::MAX_RESPONSE_BYTES && ! str_contains( $response, "\n" ) ) {
			return $this->fail( 'response_too_large' );
		}

		$line_out = trim( strtok( $response, "\n" ) ?: '' );
		if ( $line_out === '' ) {
			return $this->fail( 'empty_response' );
		}

		$decoded = json_decode( $line_out, true );
		if ( ! is_array( $decoded ) ) {
			return $this->fail( 'malformed_response' );
		}

		$ok = ! empty( $decoded['ok'] );
		$out = array(
			'ok'             => $ok,
			'command'        => isset( $decoded['command'] ) ? (string) $decoded['command'] : '',
			'purged_entries' => isset( $decoded['purged_entries'] ) ? (int) $decoded['purged_entries'] : 0,
			'purged_bytes'   => isset( $decoded['purged_bytes'] ) ? (int) $decoded['purged_bytes'] : 0,
			'not_found'      => ! empty( $decoded['not_found'] ),
		);
		if ( ! $ok ) {
			$out['error'] = isset( $decoded['error'] ) ? (string) $decoded['error'] : 'purge_failed';
			$this->bump( 'purge_failure' );
			$this->last_result = 'fail:' . $out['error'];
			$this->debug_log( 'purge failed: ' . $out['error'] );
			$this->persist_outcome( false, $out['error'], $out['purged_entries'], $out['purged_bytes'], $out['command'] );
			return $out;
		}

		if ( ! empty( $out['not_found'] ) ) {
			// Idempotent no-op: the URL/tag was already absent. Observable as
			// zero entries purged, never as a WARN/failure.
			$this->bump( 'purge_empty' );
			$this->last_result = 'empty:' . ( $out['command'] ?: 'purge' );
			$this->persist_outcome( true, 'not_found', 0, 0, $out['command'] );
			return $out;
		}
		$this->bump( 'purge_success' );
		$this->last_result = 'ok:' . ( $out['command'] ?: 'purge' );
		$this->persist_outcome( true, '', $out['purged_entries'], $out['purged_bytes'], $out['command'] );
		return $out;
	}

	/**
	 * @return array{ok:bool,error:string}
	 */
	private function fail( string $error ): array {
		$this->bump( 'purge_failure' );
		$this->last_result = 'fail:' . $error;
		$this->debug_log( 'purge failed: ' . $error );
		$this->persist_outcome( false, $error, 0, 0, '' );
		return array(
			'ok'    => false,
			'error' => $error,
		);
	}

	/**
	 * Best-effort dashboard history. Never stores the token or request line.
	 */
	private function persist_outcome( bool $ok, string $error, int $entries, int $bytes, string $command ): void {
		if ( ! function_exists( 'get_option' ) || ! function_exists( 'update_option' ) ) {
			return;
		}
		$stats = get_option( 'exyonq_cache_stats', array() );
		if ( ! is_array( $stats ) ) {
			$stats = array();
		}
		$stats['attempts'] = (int) ( $stats['attempts'] ?? 0 ) + 1;
		if ( $ok ) {
			$stats['success']      = (int) ( $stats['success'] ?? 0 ) + 1;
			$stats['last_ok']      = 1;
			$stats['last_error']   = '';
			$stats['last_command'] = $command;
			$stats['last_success_at'] = time();
		} elseif ( $error === 'not_found' ) {
			$stats['empty']      = (int) ( $stats['empty'] ?? 0 ) + 1;
			$stats['last_ok']    = 2;
			$stats['last_error'] = $error;
		} else {
			$stats['failure']    = (int) ( $stats['failure'] ?? 0 ) + 1;
			$stats['last_ok']    = 0;
			$stats['last_error'] = $error;
		}
		$stats['last_at']           = time();
		$stats['last_entries']      = $entries;
		$stats['last_bytes']        = $bytes;
		$stats['last_failure_at']   = $ok ? (int) ( $stats['last_failure_at'] ?? 0 ) : time();
		$stats['last_failure_code'] = $ok ? (string) ( $stats['last_failure_code'] ?? '' ) : $error;
		update_option( 'exyonq_cache_stats', $stats, false );
	}

	private function bump( string $key ): void {
		if ( isset( $this->counters[ $key ] ) ) {
			++$this->counters[ $key ];
		}
	}

	private function debug_log( string $message ): void {
		if ( ! defined( 'EXYONQ_CACHE_DEBUG' ) || ! EXYONQ_CACHE_DEBUG ) {
			return;
		}
		// Never include token or raw purge lines.
		if ( function_exists( 'error_log' ) ) {
			error_log( '[exyonq-cache] ' . $message );
		}
	}

	private function sanitize_socket_path( string $path ): string {
		$path = trim( $path );
		if ( $path === '' || str_contains( $path, "\0" ) ) {
			return '';
		}
		// Reject relative / traversal paths.
		if ( ! str_starts_with( $path, '/' ) || str_contains( $path, '..' ) ) {
			return '';
		}
		return $path;
	}

	private function normalize_path( string $path ): string {
		$path = trim( $path );
		if ( $path === '' ) {
			return '/';
		}
		if ( ! str_starts_with( $path, '/' ) ) {
			$path = '/' . $path;
		}
		return $path;
	}
}
