<?php

namespace classicframework\auth;

use classicframework\core\App;
use classicframework\core\Config;
use classicframework\core\BridgeInterface;

class Bridge implements BridgeInterface
{
  public static function register(App $app)
  {
    $config = Config::extract('auth');

    $db = $app->get_service('db');
    $session = $app->get_service('session');
    $cookie = $app->get_service('cookie');
    $flash = $app->get_service('flash');

    if (!is_object($db) || !is_object($session)) {
      throw new \Exception('Auth requires db and session services');
    }

    $remember_enabled = isset($config['remember_enabled']) ? (bool) $config['remember_enabled'] : true;

    if ($remember_enabled && !is_object($cookie)) {
      throw new \Exception('Auth remember me requires cookie service');
    }

    $auth = new Auth($config, $db, $session, $flash, $cookie);

    $app->set_service('auth', $auth);
    $app->add_controller_filter('before', array($auth, 'before_filter'));
  }
}