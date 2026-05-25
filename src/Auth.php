<?php

namespace classicframework\auth;

class Auth
{
  protected $config = array();
  protected $db = null;
  protected $session = null;
  protected $cookie = null;
  protected $flash = null;
  protected $user = false;

  public function __construct($config = array(), $db = null, $session = null, $flash = null, $cookie = null)
  {
    $this->config = is_array($config) ? $config : array();
    $this->db = $db;
    $this->session = $session;
    $this->flash = $flash;
    $this->cookie = $cookie;
  }

  protected function login_from_remember_cookie()
  {
    if (!$this->remember_enabled() || $this->id() > 0 || !is_object($this->cookie)) {
      return false;
    }

    $value = $this->cookie->get($this->remember_cookie_name(), '');
    $parts = explode(':', $value);

    if (count($parts) !== 2) {
      return false;
    }

    $selector = $parts[0];
    $validator = $parts[1];

    $row = $this->db->row(
      'SELECT * FROM ' . $this->db->table($this->remember_tokens_table())
      . ' WHERE selector = ' . $this->db->value($selector)
      . ' LIMIT 1'
    );

    if (!$row) {
      return false;
    }

    if (strtotime($row['expires_at']) < time()) {
      return false;
    }

    if (!$this->verify_password($validator, $row['token_hash'])) {
      return false;
    }

    $this->db->update($this->remember_tokens_table(), array(
      'last_used_at' => date('Y-m-d H:i:s'),
    ), array(
      'id' => (int) $row['id'],
    ));

    $user = $this->db->row(
      'SELECT * FROM ' . $this->db->table($this->table())
      . ' WHERE id = ' . (int) $row['user_id']
      . ' LIMIT 1'
    );

    if (!$user) {
      return false;
    }

    $this->login($user);

    $this->db->delete($this->remember_tokens_table(), array(
      'id' => (int) $row['id'],
    ));

    $this->remember($user);

    return true;
  }

  public function remember_devices()
  {
    $user_id = $this->id();

    if ($user_id < 1) {
      return array();
    }

    $current_token = $this->session->get($this->session_token_key(), '');

    $rows = $this->db->rows(
      'SELECT id, session_token, remember_selector, expires_at, created_at, last_seen_at, ip_address, user_agent'
      . ' FROM ' . $this->db->table($this->sessions_table())
      . ' WHERE user_id = ' . (int) $user_id
      . ' AND revoked_at IS NULL'
      . ' AND (expires_at IS NULL OR expires_at >= ' . $this->db->value(date('Y-m-d H:i:s')) . ')'
      . ' ORDER BY last_seen_at DESC, created_at DESC'
    );

    foreach ($rows as $key => $row) {
      $rows[$key]['is_current'] = $current_token !== '' && $row['session_token'] === $current_token;
    }

    return $rows;
  }

  public function logout_device($id)
  {
    $user_id = $this->id();
    $id = (int) $id;

    if ($user_id < 1 || $id < 1) {
      return false;
    }

    $device = $this->db->row(
      'SELECT * FROM ' . $this->db->table($this->sessions_table())
      . ' WHERE id = ' . (int) $id
      . ' AND user_id = ' . (int) $user_id
      . ' LIMIT 1'
    );

    if (!$device) {
      return false;
    }

    $current_token = $this->session->get($this->session_token_key(), '');
    $is_current = $current_token !== '' && $device['session_token'] === $current_token;

    $this->db->update($this->sessions_table(), array(
      'revoked_at' => date('Y-m-d H:i:s'),
    ), array(
      'id' => $id,
      'user_id' => $user_id,
    ));

    if (!empty($device['remember_selector'])) {
      $this->db->delete($this->remember_tokens_table(), array(
        'selector' => $device['remember_selector'],
      ));
    }

    if ($is_current && is_object($this->cookie)) {
      $this->cookie->delete($this->remember_cookie_name());
    }

    return $is_current;
  }

  public function logout_other_devices()
  {
    $user_id = $this->id();

    if ($user_id < 1) {
      return false;
    }

    $current_token = $this->session->get($this->session_token_key(), '');

    if ($current_token === '') {
      return false;
    }

    $current_device = $this->db->row(
      'SELECT * FROM ' . $this->db->table($this->sessions_table())
      . ' WHERE user_id = ' . (int) $user_id
      . ' AND session_token = ' . $this->db->value($current_token)
      . ' LIMIT 1'
    );

    $current_remember_selector = '';

    if ($current_device && !empty($current_device['remember_selector'])) {
      $current_remember_selector = $current_device['remember_selector'];
    }

    $this->db->query(
      'UPDATE ' . $this->db->table($this->sessions_table())
      . ' SET revoked_at = ' . $this->db->value(date('Y-m-d H:i:s'))
      . ' WHERE user_id = ' . (int) $user_id
      . ' AND session_token != ' . $this->db->value($current_token)
    );

    if ($current_remember_selector !== '') {
      $this->db->query(
        'DELETE FROM ' . $this->db->table($this->remember_tokens_table())
        . ' WHERE user_id = ' . (int) $user_id
        . ' AND selector != ' . $this->db->value($current_remember_selector)
      );
    } else {
      $this->db->delete($this->remember_tokens_table(), array(
        'user_id' => $user_id,
      ));
    }

    return true;
  }

  public function logout_all_devices()
  {
    $user_id = $this->id();

    if ($user_id < 1) {
      return false;
    }

    $this->db->delete($this->remember_tokens_table(), array(
      'user_id' => $user_id,
    ));

    if (is_object($this->cookie)) {
      $this->cookie->delete($this->remember_cookie_name());
    }

    $this->db->query(
      'UPDATE ' . $this->db->table($this->sessions_table())
      . ' SET revoked_at = ' . $this->db->value(date('Y-m-d H:i:s'))
      . ' WHERE user_id = ' . (int) $user_id
    );

    return true;
  }

  protected function current_remember_selector()
  {
    if (!is_object($this->cookie)) {
      return '';
    }

    $value = $this->cookie->get($this->remember_cookie_name(), '');
    $parts = explode(':', (string) $value);

    if (count($parts) !== 2) {
      return '';
    }

    return (string) $parts[0];
  }

  public function before_filter($controller)
  {
    $this->silent_cleanup();

    $this->login_from_remember_cookie();

    if ($this->is_public_controller_action($controller)) {
      return null;
    }

    if (!$this->check()) {
      return $this->require_login();
    }

    return null;
  }

  protected function is_public_controller_action($controller)
  {
    if (!is_object($controller)) {
      return false;
    }

    $action = strtolower($controller->action_name());

    if ($action === '') {
      return false;
    }

    $actions = $this->controller_public_actions($controller);
    $actions = array_map('strtolower', $actions);

    return in_array($action, $actions, true);
  }

  protected function controller_public_actions($controller)
  {
    if (!is_object($controller)) {
      return array();
    }

    $class = new \ReflectionClass($controller);

    if (!$class->hasProperty('public_actions')) {
      return array();
    }

    $property = $class->getProperty('public_actions');

    if (!$property->isProtected()) {
      return array();
    }

    $property->setAccessible(true);

    $value = $property->getValue($controller);

    return is_array($value) ? $value : array();
  }

  public function attempt($email, $password, $remember = false)
  {
    $email = strtolower(trim((string) $email));
    $password = (string) $password;

    if ($email === '' || $password === '') {
      return false;
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
      return false;
    }

    if ($this->login_throttle_enabled() && $this->is_login_throttled($email)) {
      if ($this->flash) {
        $this->flash->error('Too many login attempts. Try later.');
      }

      return false;
    }

    $user = $this->find_user($email);

    if (!$user || (isset($user['is_active']) && (int) $user['is_active'] !== 1)) {
      $this->record_failed_login($email);
      return false;
    }

    if (!$this->verify_password($password, $user['password_hash'])) {
      $this->record_failed_login($email);
      return false;
    }

    $this->clear_failed_logins($email);
    $this->login($user);
    $this->update_last_login($user);

    if ($remember && $this->remember_enabled()) {
      $this->remember($user);
    }

    return true;
  }

  public function login($user)
  {
    if (!is_array($user) || !isset($user['id'])) {
      return false;
    }

    if (method_exists($this->session, 'regenerate')) {
      $this->session->regenerate(true);
    }

    $this->session->set($this->session_key(), (int) $user['id']);
    $this->user = $user;

    $this->create_session_record($user);

    return true;
  }

  protected function forget_current_device()
  {
    if (!is_object($this->cookie)) {
      return false;
    }

    $value = $this->cookie->get($this->remember_cookie_name(), '');
    $parts = explode(':', (string) $value);

    if (count($parts) === 2) {
      $this->db->delete($this->remember_tokens_table(), array(
        'selector' => $parts[0],
      ));
    }

    $this->cookie->delete($this->remember_cookie_name());

    return true;
  }

  public function logout()
  {
    $this->forget_current_device();

    $token = $this->session->get($this->session_token_key(), '');

    if ($token !== '') {
      $this->db->query(
        'UPDATE ' . $this->db->table($this->sessions_table())
        . ' SET revoked_at = ' . $this->db->value(date('Y-m-d H:i:s'))
        . ' WHERE session_token = ' . $this->db->value($token)
      );
    }

    $this->session->delete($this->session_token_key());

    $this->session->delete($this->session_key());

    if (method_exists($this->session, 'regenerate')) {
      $this->session->regenerate(true);
    }

    $this->user = false;

    return true;
  }

  public function check()
  {
    return $this->user() ? true : false;
  }

  public function id()
  {
    $id = $this->session->get($this->session_key(), 0);

    return (int) $id;
  }

  public function user()
  {
    if (is_array($this->user)) {
      return $this->user;
    }

    $id = $this->id();

    if ($id < 1) {
      return null;
    }

    if (!$this->validate_current_session($id)) {
      $this->logout();
      return null;
    }

    $user = $this->db->row(
      'SELECT * FROM ' . $this->db->table($this->table())
      . ' WHERE id = ' . (int) $id
      . ' LIMIT 1'
    );

    if (!$user) {
      $this->logout();
      return null;
    }

    if (isset($user['is_active']) && (int) $user['is_active'] !== 1) {
      $this->logout();
      return null;
    }

    $this->user = $user;

    return $this->user;
  }

  public function display_name()
  {
    $user = $this->user();

    if (!$user) {
      return '';
    }

    if (isset($user['name']) && trim((string) $user['name']) !== '') {
      return (string) $user['name'];
    }

    if (isset($user['email'])) {
      return (string) $user['email'];
    }

    return '';
  }

  public function require_login($redirect = null)
  {
    if ($this->check()) {
      return null;
    }

    if ($redirect === null) {
      $redirect = $this->login_url();
    }

    if (is_object($this->flash) && method_exists($this->flash, 'error')) {
      $this->flash->error('Please log in.');
    }

    if (!headers_sent()) {
      header('Location: ' . (string) $redirect, true, 302);
      return false;
    }

    echo 'Please log in.';
    return false;
  }

  public function password_hash($password)
  {
    $password = (string) $password;

    if (function_exists('password_hash')) {
      return password_hash($password, PASSWORD_DEFAULT);
    }

    $salt = $this->random_salt();

    return crypt($password, '$2y$10$' . $salt . '$');
  }

  public function verify_password($password, $hash)
  {
    $password = (string) $password;
    $hash = (string) $hash;

    if ($hash === '') {
      return false;
    }

    if (function_exists('password_verify')) {
      return password_verify($password, $hash);
    }

    return $this->compare(crypt($password, $hash), $hash);
  }

  public function login_url()
  {
    return isset($this->config['login_url']) ? (string) $this->config['login_url'] : '/login';
  }

  public function after_login_url()
  {
    return isset($this->config['after_login_url']) ? (string) $this->config['after_login_url'] : '/';
  }

  public function after_logout_url()
  {
    return isset($this->config['after_logout_url']) ? (string) $this->config['after_logout_url'] : '/login';
  }

  protected function find_user($email)
  {
    return $this->db->row(
      'SELECT * FROM ' . $this->db->table($this->table())
      . ' WHERE email = ' . $this->db->value(strtolower(trim((string) $email)))
      . ' LIMIT 1'
    );
  }

  protected function table()
  {
    return isset($this->config['table']) ? (string) $this->config['table'] : 'users';
  }

  protected function session_key()
  {
    return isset($this->config['session_key']) ? (string) $this->config['session_key'] : '_auth_user_id';
  }

  protected function remember_cookie_name()
  {
    return isset($this->config['remember_cookie_name']) ? (string) $this->config['remember_cookie_name'] : '_remember';
  }

  protected function remember_lifetime()
  {
    return isset($this->config['remember_lifetime']) ? (int) $this->config['remember_lifetime'] : 2592000;
  }

  public function remember($user)
  {
    if (!is_object($this->cookie)) {
      return false;
    }

    $selector = $this->random_token(16);
    $validator = $this->random_token(32);

    $this->db->insert($this->remember_tokens_table(), array(
      'user_id' => (int) $user['id'],
      'selector' => $selector,
      'token_hash' => $this->password_hash($validator),
      'expires_at' => date('Y-m-d H:i:s', time() + $this->remember_lifetime()),
      'ip_address' => $this->client_ip(),
      'user_agent' => $this->user_agent(),
      'created_at' => date('Y-m-d H:i:s'),
    ));

    $session_token = $this->session->get($this->session_token_key(), '');

    if ($session_token !== '') {
      $this->db->update($this->sessions_table(), array(
        'remember_selector' => $selector,
      ), array(
        'session_token' => $session_token,
      ));
    }

    return $this->cookie->set(
      $this->remember_cookie_name(),
      $selector . ':' . $validator,
      $this->remember_lifetime(),
      null,
      null,
      $this->remember_cookie_secure(),
      $this->remember_cookie_httponly()
    );
  }

  protected function random_token($bytes)
  {
    $bytes = (int) $bytes;

    if (function_exists('random_bytes')) {
      return bin2hex(random_bytes($bytes));
    }

    if (function_exists('openssl_random_pseudo_bytes')) {
      return bin2hex(openssl_random_pseudo_bytes($bytes));
    }

    return sha1(uniqid(mt_rand(), true) . microtime(true));
  }

  protected function random_salt()
  {
    if (function_exists('random_bytes')) {
      return substr(str_replace('+', '.', base64_encode(random_bytes(16))), 0, 22);
    }

    if (function_exists('openssl_random_pseudo_bytes')) {
      return substr(str_replace('+', '.', base64_encode(openssl_random_pseudo_bytes(16))), 0, 22);
    }

    return substr(str_replace('+', '.', base64_encode(sha1(uniqid(mt_rand(), true), true))), 0, 22);
  }

  protected function update_last_login($user)
  {
    if (!isset($user['id'])) {
      return false;
    }

    return $this->db->update($this->table(), array(
      'last_login_at' => date('Y-m-d H:i:s'),
      'last_login_ip' => $this->client_ip(),
      'updated_at' => date('Y-m-d H:i:s'),
    ), array(
      'id' => (int) $user['id'],
    ));
  }

  protected function is_login_throttled($email)
  {
    $email = strtolower(trim((string) $email));

    $ip_row = $this->login_attempt_row($email, $this->client_ip());
    $email_row = $this->login_attempt_row($email, $this->global_login_ip_key());

    return $this->login_attempt_row_is_locked($ip_row)
      || $this->login_attempt_row_is_locked($email_row);
  }

  protected function record_failed_login($email)
  {
    if (!$this->login_throttle_enabled()) {
      return false;
    }

    $email = strtolower(trim((string) $email));

    $this->record_failed_login_for_key($email, $this->client_ip());
    $this->record_failed_login_for_key($email, $this->global_login_ip_key());

    return true;
  }

  protected function global_login_ip_key()
  {
    return '*';
  }

  protected function record_failed_login_for_key($email, $ip)
  {
    $now = date('Y-m-d H:i:s');
    $row = $this->login_attempt_row($email, $ip);
    $window = $this->login_throttle_window();

    if (!$row) {
      return $this->db->insert($this->login_attempts_table(), array(
        'email' => $email,
        'ip_address' => $ip,
        'failed_count' => 1,
        'first_attempt_at' => $now,
        'last_attempt_at' => $now,
        'locked_until' => null,
      ));
    }

    if (strtotime($row['first_attempt_at']) < time() - $window) {
      $failed_count = 1;
      $first_attempt_at = $now;
    } else {
      $failed_count = (int) $row['failed_count'] + 1;
      $first_attempt_at = $row['first_attempt_at'];
    }

    $locked_until = null;

    if ($failed_count >= $this->login_throttle_max_attempts()) {
      $locked_until = date('Y-m-d H:i:s', time() + $this->login_throttle_lock_seconds());
    }

    return $this->db->update($this->login_attempts_table(), array(
      'failed_count' => $failed_count,
      'last_attempt_at' => $now,
      'locked_until' => $locked_until,
      'first_attempt_at' => $first_attempt_at,
    ), array(
      'id' => (int) $row['id'],
    ));
  }

  protected function client_ip()
  {
    if ($this->trust_proxy_headers()) {
      if (!empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        return $_SERVER['HTTP_CF_CONNECTING_IP'];
      }

      if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $parts = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
        return trim($parts[0]);
      }
    }

    if (!empty($_SERVER['REMOTE_ADDR'])) {
      return $_SERVER['REMOTE_ADDR'];
    }

    return '';
  }

  protected function trust_proxy_headers()
  {
    return isset($this->config['trust_proxy_headers'])
      ? (bool) $this->config['trust_proxy_headers']
      : false;
  }

  protected function clear_failed_logins($email)
  {
    return $this->db->delete($this->login_attempts_table(), array(
      'email' => strtolower(trim((string) $email)),
    ));
  }

  protected function login_attempt_row($email, $ip = null)
  {
    if ($ip === null) {
      $ip = $this->client_ip();
    }

    return $this->db->row(
      'SELECT * FROM ' . $this->db->table($this->login_attempts_table())
      . ' WHERE email = ' . $this->db->value(strtolower(trim((string) $email)))
      . ' AND ip_address = ' . $this->db->value((string) $ip)
      . ' LIMIT 1'
    );
  }



  protected function login_attempt_row_is_locked($row)
  {
    if (!$row) {
      return false;
    }

    if (isset($row['locked_until']) && $row['locked_until'] !== null && $row['locked_until'] !== '') {
      return strtotime($row['locked_until']) > time();
    }

    return false;
  }


  protected function login_throttle_enabled()
  {
    return isset($this->config['login_throttle_enabled']) ? (bool) $this->config['login_throttle_enabled'] : true;
  }

  protected function login_throttle_max_attempts()
  {
    return isset($this->config['login_throttle_max_attempts']) ? (int) $this->config['login_throttle_max_attempts'] : 5;
  }

  protected function login_throttle_lock_seconds()
  {
    return isset($this->config['login_throttle_lock_seconds']) ? (int) $this->config['login_throttle_lock_seconds'] : 900;
  }

  protected function login_attempts_table()
  {
    return isset($this->config['login_attempts_table']) ? (string) $this->config['login_attempts_table'] : 'auth_login_attempts';
  }

  protected function remember_tokens_table()
  {
    return isset($this->config['remember_tokens_table']) ? (string) $this->config['remember_tokens_table'] : 'auth_remember_tokens';
  }

  protected function user_agent()
  {
    if (isset($_SERVER['HTTP_USER_AGENT'])) {
      return substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 255);
    }

    return '';
  }

  protected function compare($a, $b)
  {
    if (function_exists('hash_equals')) {
      return hash_equals($a, $b);
    }

    if (strlen($a) !== strlen($b)) {
      return false;
    }

    $result = 0;

    for ($i = 0; $i < strlen($a); $i++) {
      $result |= ord($a[$i]) ^ ord($b[$i]);
    }

    return $result === 0;
  }

  protected function remember_cookie_secure()
  {
    return isset($this->config['remember_cookie_secure']) ? (bool) $this->config['remember_cookie_secure'] : false;
  }

  protected function remember_cookie_httponly()
  {
    return isset($this->config['remember_cookie_httponly']) ? (bool) $this->config['remember_cookie_httponly'] : true;
  }

  protected function login_throttle_window()
  {
    return isset($this->config['login_throttle_window']) ? (int) $this->config['login_throttle_window'] : 900;
  }

  public function remember_enabled()
  {
    return isset($this->config['remember_enabled']) ? (bool) $this->config['remember_enabled'] : true;
  }

  protected function session_token_key()
  {
    return '_auth_session_token';
  }

  protected function sessions_table()
  {
    return isset($this->config['sessions_table']) ? (string) $this->config['sessions_table'] : 'auth_sessions';
  }

  protected function create_session_record($user)
  {
    $token = $this->random_token(32);

    $remember_selector = null;

    if (is_object($this->cookie)) {
      $value = $this->cookie->get($this->remember_cookie_name(), '');
      $parts = explode(':', (string) $value);

      if (count($parts) === 2) {
        $remember_selector = $parts[0];
      }
    }

    $this->db->insert($this->sessions_table(), array(
      'user_id' => (int) $user['id'],
      'session_token' => $token,
      'remember_selector' => $remember_selector,
      'ip_address' => $this->client_ip(),
      'user_agent' => $this->user_agent(),
      'last_seen_at' => date('Y-m-d H:i:s'),
      'expires_at' => date('Y-m-d H:i:s', time() + 2592000),
      'revoked_at' => null,
      'created_at' => date('Y-m-d H:i:s'),
    ));

    $this->session->set($this->session_token_key(), $token);

    return $token;
  }

  protected function validate_current_session($user_id)
  {
    $token = $this->session->get($this->session_token_key(), '');

    if ($token === '') {
      return false;
    }

    $row = $this->db->row(
      'SELECT * FROM ' . $this->db->table($this->sessions_table())
      . ' WHERE session_token = ' . $this->db->value($token)
      . ' AND user_id = ' . (int) $user_id
      . ' LIMIT 1'
    );

    if (!$row) {
      return false;
    }

    if ($row['revoked_at'] !== null && $row['revoked_at'] !== '') {
      return false;
    }

    if (
      $row['expires_at'] !== null
      && $row['expires_at'] !== ''
      && strtotime($row['expires_at']) < time()
    ) {
      return false;
    }

    $this->db->update($this->sessions_table(), array(
      'last_seen_at' => date('Y-m-d H:i:s'),
    ), array(
      'id' => (int) $row['id'],
    ));

    return true;
  }

  protected function cleanup_enabled()
  {
    return isset($this->config['cleanup_enabled'])
      ? (bool) $this->config['cleanup_enabled']
      : true;
  }

  protected function cleanup()
  {
    $now = date('Y-m-d H:i:s');

    $this->db->query(
      'DELETE FROM ' . $this->db->table($this->remember_tokens_table())
      . ' WHERE expires_at < ' . $this->db->value($now)
    );

    $this->db->query(
      'DELETE FROM ' . $this->db->table($this->sessions_table())
      . ' WHERE revoked_at IS NOT NULL'
      . ' OR (expires_at IS NOT NULL AND expires_at < ' . $this->db->value($now) . ')'
    );

    return true;
  }

  protected function silent_cleanup()
  {
    if (!$this->cleanup_enabled()) {
      return false;
    }

    try {
      $this->cleanup();
    } catch (\Exception $e) {
      return false;
    }

    return true;
  }
}