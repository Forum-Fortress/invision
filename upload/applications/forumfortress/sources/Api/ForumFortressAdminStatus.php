<?php
/**
 * Account and release display cache for the Forum Fortress ACP integrations.
 * Keep PHP 5.5-compatible syntax for the MyBB 1.8 integration.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

final class ForumFortressAdminStatus
{
    const STATUS_TTL = 3600;
    const RELEASE_TTL = 86400;
    const RETRY_DELAY = 60;
    private $load;
    private $save;
    private $identity;
    private $connected;
    private $platform;
    private $version;

    public function __construct(callable $load, callable $save, $identity, $connected, $platform, $version)
    {
        $this->load = $load;
        $this->save = $save;
        $this->identity = $identity;
        $this->connected = $connected;
        $this->platform = $platform;
        $this->version = $version;
    }

    private function load()
    {
        $load = $this->load;
        $state = $load();
        if (!is_array($state)) {
            return [];
        }
        if ((isset($state['identity']) ? $state['identity'] : '') !== $this->identity) {
            return array_intersect_key($state, array_flip(['release', 'release_version', 'release_at', 'release_attempt_at']));
        }
        return $state;
    }

    private function save(array $state)
    {
        $state['identity'] = $this->identity;
        $save = $this->save;
        $save($state);
    }

    public function invalidate()
    {
        $state = $this->load();
        $state['invalidated'] = true;
        unset($state['status_attempt_at']);
        $this->save($state);
    }

    /** The existing hourly job or authorized ACP may refresh this local cache. */
    public function refresh(callable $fetchStatus, callable $fetchRelease, $force = false)
    {
        if (!$this->connected) {
            return $this->view();
        }
        $lock = $this->acquireLock();
        if (!$lock) {
            return $this->view();
        }
        try {
            $state = $this->load();
            $now = time();
            if (($force || $this->isStale($state, $now)) && $now - (int) (isset($state['status_attempt_at']) ? $state['status_attempt_at'] : 0) >= ($force ? 5 : self::RETRY_DELAY)) {
                $state['status_attempt_at'] = $now;
                $state['invalidated'] = true;
                $this->save($state);
                try {
                    $status = $fetchStatus();
                    if (is_array($status) && isset($status['site_id']) && isset($status['plan'])) {
                        $this->recordStatus($status);
                    }
                } catch (\Exception $e) {
                    // Keep the last success and mark it stale; transport owns diagnostics.
                } catch (\Throwable $e) {
                    // A PHP runtime error leaves the last successful status intact.
                }
            }
            $state = $this->load();
            if ((isset($state['release_version']) ? $state['release_version'] : '') !== $this->version || $now - (int) (isset($state['release_attempt_at']) ? $state['release_attempt_at'] : 0) >= self::RELEASE_TTL) {
                if ((isset($state['release_version']) ? $state['release_version'] : '') !== $this->version) {
                    unset($state['release'], $state['release_at']);
                }
                $state['release_version'] = $this->version;
                $state['release_attempt_at'] = $now;
                $this->save($state);
                try {
                    $release = $this->displayRelease($fetchRelease());
                    if ($release !== null) {
                        $state = $this->load();
                        $state['release'] = $release;
                        $state['release_at'] = time();
                        $this->save($state);
                    }
                } catch (\Exception $e) {
                    // Unknown release metadata never indicates an available upgrade.
                } catch (\Throwable $e) {
                    // Keep the last verified release if a runtime error occurs.
                }
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        return $this->view();
    }

    private function acquireLock()
    {
        // The filename is derived from the installation identity (including a
        // non-rendered credential hash). No account or email data is written.
        $path = sys_get_temp_dir() . '/ff-admin-' . hash('sha256', $this->platform . ':' . $this->identity) . '.lock';
        $lock = @fopen($path, 'c');
        if (!$lock) {
            return null;
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);
            return null;
        }
        return $lock;
    }

    public function register($email, callable $submit)
    {
        if (strlen($email) > 254 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return ['error' => 'Enter a valid email address.'];
        }
        if (!$this->connected || !($lock = $this->acquireLock())) {
            return ['error' => 'A registration or sync is already running, or the forum is disconnected. Please retry.'];
        }
        try {
            $view = $this->view();
            if (!$view['registrationAllowed']) {
                return ['error' => 'Refresh the account status or wait for the resend cooldown before trying again.'];
            }
            $state = $this->load();
            $state['local_resend_at'] = time() + self::RETRY_DELAY;
            $this->save($state);
            $response = $submit($email, $view['account']);
            if (!is_array($response)) {
                return ['error' => 'The confirmation request could not be completed. Check the connection and try again.'];
            }
            $state = $this->load();
            if ((isset($response['registration_pending']) ? $response['registration_pending'] : null) === true) {
                $state['local_pending_until'] = time() + 3600;
            }
            $state['invalidated'] = true;
            unset($state['status_attempt_at']);
            $this->save($state);
            return ['status' => (isset($response['registration_pending']) ? $response['registration_pending'] : null) === true ? 'pending' : 'refresh'];
        } catch (\Exception $e) {
            return ['error' => 'The confirmation request could not be completed. Check the connection and try again.'];
        } catch (\Throwable $e) {
            return ['error' => 'The confirmation request could not be completed. Check the connection and try again.'];
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public function recordStatus(array $raw)
    {
        if (!$this->connected || !isset($raw['site_id'], $raw['plan'])) {
            return;
        }
        $state = $this->load();
        $status = self::displayStatus($raw);
        $state['status'] = $status;
        $state['status_at'] = time();
        $state['status_attempt_at'] = time();
        unset($state['invalidated']);
        if (isset($status['account_state']) || (isset($status['mode']) ? $status['mode'] : '') === 'registered') {
            unset($state['local_pending_until'], $state['local_resend_at']);
        }
        $this->save($state);
    }

    public function recordRelease($raw)
    {
        if (!$this->connected) return;
        $state = $this->load();
        if ((isset($state['release_version']) ? $state['release_version'] : '') !== $this->version) {
            unset($state['release'], $state['release_at']);
        }
        $state['release_version'] = $this->version;
        $state['release_attempt_at'] = time();
        $release = $this->displayRelease($raw);
        if ($release !== null) {
            $state['release'] = $release;
            $state['release_at'] = time();
        }
        $this->save($state);
    }

    public function releaseDue()
    {
        $state = $this->load();
        return (isset($state['release_version']) ? $state['release_version'] : '') !== $this->version || time() - (int) (isset($state['release_attempt_at']) ? $state['release_attempt_at'] : 0) >= self::RELEASE_TTL;
    }

    private function isStale(array $state, $now)
    {
        $checked = (int) (isset($state['status_at']) ? $state['status_at'] : 0);
        $status = (isset($state['status']) ? $state['status'] : []);
        if (!empty($state['invalidated']) || !$checked || $now - $checked >= self::STATUS_TTL
            || (!empty($status['status_generated_at']) && $now - (int) $status['status_generated_at'] >= self::STATUS_TTL)) {
            return true;
        }
        foreach ([(isset($status['trial_ends_at']) ? $status['trial_ends_at'] : null), (isset($status['plan_renews_at']) ? $status['plan_renews_at'] : null), (isset($status['plan_ends_at']) ? $status['plan_ends_at'] : null), (isset($status['next_plan_at']) ? $status['next_plan_at'] : null), (isset($status['registration_pending_until']) ? $status['registration_pending_until'] : null),
            (isset($status['plan_enforcement']['daily_resets_at']) ? $status['plan_enforcement']['daily_resets_at'] : null), (isset($status['plan_enforcement']['monthly_resets_at']) ? $status['plan_enforcement']['monthly_resets_at'] : null),
            (isset($status['attack_mode']['expires']) ? $status['attack_mode']['expires'] : null)] as $transition) {
            if (is_int($transition) && $checked < $transition && $transition <= $now) {
                return true;
            }
        }
        return gmdate('Y-m-d', $checked) !== gmdate('Y-m-d', $now);
    }

    public static function displayStatus(array $raw)
    {
        $status = self::fields($raw, [
            'plan', 'mode', 'account_state', 'registration_required', 'registration_pending',
            'registration_pending_until', 'registration_resend_at', 'trial_ends_at', 'trial_revert_plan',
            'plan_renews_at', 'plan_ends_at', 'next_plan', 'next_plan_at',
            'status_generated_at', 'attack_mode_active', 'attack_mode_allowed', 'dataset_version', 'key_type', 'autoblock_limit',
        ]);
        foreach ([
            'stats' => array('current_month_checks', 'allows', 'blocks'),
            'plan_enforcement' => array('limit_reached', 'daily_resets_at', 'monthly_resets_at', 'monthly_checks_unlimited',
                'blocks_today', 'autoblock_limit', 'checks_today', 'checks_this_month', 'monthly_check_limit', 'daily_check_limit'),
            'attack_mode' => array('enabled', 'expires'),
            'host' => array('matched', 'plan_override'),
            'limits' => array('autoblock_per_day'),
        ] as $group => $keys) {
            if (is_array(isset($raw[$group]) ? $raw[$group] : null)) {
                $status[$group] = self::fields($raw[$group], $keys);
            }
        }
        if (is_array(isset($raw['plan_enforcement']['reasons']) ? $raw['plan_enforcement']['reasons'] : null)) {
            $status['plan_enforcement']['reasons'] = array_values(array_intersect(['autoblock_limit', 'daily_checks_limit', 'monthly_checks_limit'], $raw['plan_enforcement']['reasons']));
        }
        return $status;
    }

    private static function fields(array $source, array $keys)
    {
        return array_filter(array_intersect_key($source, array_flip($keys)), static function ($value) {
            return is_scalar($value) || $value === null;
        });
    }

    private function displayRelease($raw)
    {
        if (!is_array($raw) || (isset($raw['platform']) ? $raw['platform'] : '') !== $this->platform || (isset($raw['current_version']) ? $raw['current_version'] : '') !== $this->version
            || !is_string(isset($raw['latest_version']) ? $raw['latest_version'] : null) || !preg_match('/^\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)\d+)?$/iD', $raw['latest_version'])) {
            return null;
        }
        $latest = $raw['latest_version'];
        $extensions = ['mybb' => 'zip', 'phpbb' => 'zip', 'smf' => 'tar.gz', 'invision' => 'tar'];
        $expected = $this->platform === 'flarum'
            ? 'https://packagist.org/packages/forumfortress/flarum'
            : 'https://forumfortress.com/downloads/forumfortress-' . $this->platform . '-' . $latest . '.' . (isset($extensions[$this->platform]) ? $extensions[$this->platform] : 'zip');
        if ((isset($raw['download_url']) ? $raw['download_url'] : '') !== $expected) {
            return null;
        }
        $comparison = version_compare($this->version, $latest);
        return ['latest' => $latest, 'state' => $comparison < 0 ? 'available' : ($comparison === 0 ? 'current' : 'ahead'), 'url' => $comparison < 0 ? $expected : null];
    }

    public function view()
    {
        $state = $this->load();
        $now = time();
        $status = (isset($state['status']) ? $state['status'] : []);
        $stale = $this->isStale($state, $now);
        $account = (isset($status['account_state']) ? $status['account_state'] : null);
        if ($account === null) {
            $account = (isset($status['mode']) ? $status['mode'] : '') === 'anonymous' && (isset($status['registration_required']) ? $status['registration_required'] : false) === true ? 'anonymous' : 'unknown';
            if ((isset($status['mode']) ? $status['mode'] : '') === 'registered' && (isset($status['registration_required']) ? $status['registration_required'] : false) === true) {
                $account = 'recovery';
            }
        }
        if ($account === 'anonymous' && (int) (isset($state['local_pending_until']) ? $state['local_pending_until'] : 0) > $now) {
            $account = 'pending';
        }
        $usage = (isset($status['plan_enforcement']) ? $status['plan_enforcement'] : []);
        $attack = !$stale && (isset($status['attack_mode_active']) ? $status['attack_mode_active'] : (isset($status['attack_mode']['enabled']) ? $status['attack_mode']['enabled'] : false)) === true;
        $confirmed = $this->connected && !$stale && !empty($status['plan']) && strpos((string) (isset($status['key_type']) ? $status['key_type'] : ''), 'offline') !== 0
            && (isset($status['key_type']) ? $status['key_type'] : '') !== 'recovery';
        $limited = $confirmed && (isset($usage['limit_reached']) ? $usage['limit_reached'] : null) === true && !$attack;
        $active = $confirmed && ((isset($usage['limit_reached']) ? $usage['limit_reached'] : null) === false || $attack);
        $release = (isset($state['release_version']) ? $state['release_version'] : '') === $this->version ? (isset($state['release']) ? $state['release'] : []) : [];
        $releaseAt = (int) (isset($state['release_at']) ? $state['release_at'] : 0);
        if (!$releaseAt || $now - $releaseAt >= self::RELEASE_TTL) {
            $release = ['state' => $releaseAt ? 'stale' : 'unknown', 'latest' => (isset($release['latest']) ? $release['latest'] : null)];
        }
        $resendAt = max((int) (isset($state['local_resend_at']) ? $state['local_resend_at'] : 0), (int) (isset($status['registration_resend_at']) ? $status['registration_resend_at'] : 0));
        return [
            'status' => $status, 'connected' => $this->connected, 'active' => $active, 'stale' => $stale,
            'account' => $account, 'limited' => $limited, 'attackActive' => $attack,
            'registrationAllowed' => $this->connected && !$stale && in_array($account, ['anonymous', 'pending', 'recovery'], true) && $now >= $resendAt,
            'resendAllowed' => !$stale && $account === 'pending' && $now >= $resendAt,
            'checkedAt' => !empty($state['status_at']) ? gmdate('j M Y, H:i', (int) $state['status_at']) . ' UTC' : null,
            'release' => $release, 'installedVersion' => $this->version,
        ];
    }

    /** The protection summary uses the same verified state as the account card. */
    public static function protectionLabel($enabled, array $card)
    {
        if (!$enabled) return 'Disabled';
        if (!$card['connected']) return 'Setup required';
        if ($card['active']) return 'Active';
        if ($card['limited']) return 'Limited';
        return 'Needs check';
    }

    /** Labels shared by native dashboards. Values are escaped by the platform renderer. */
    public static function labels(array $card)
    {
        $status = $card['status'];
        $usage = (isset($status['plan_enforcement']) ? $status['plan_enforcement'] : []);
        $rows = ['Plan' => isset($status['plan']) ? ucfirst((string) $status['plan']) : 'Unavailable'];
        if ($card['account'] === 'linked' && !$card['stale']) $rows['Account'] = 'Email verified';
        if (!empty($status['trial_ends_at'])) {
            $trialActive = (int) $status['trial_ends_at'] > time();
            if ($trialActive && !$card['stale']) $rows['Plan'] .= ' · Free trial';
            $rows[$trialActive ? 'Free trial ends' : 'Trial ended'] = gmdate('j M Y, H:i', (int) $status['trial_ends_at']) . ' UTC';
            if (!empty($status['trial_revert_plan'])) {
                $rows['Next plan'] = ucfirst((string) $status['trial_revert_plan']);
            }
        }
        if (!empty($status['plan_renews_at'])) $rows[$card['stale'] ? 'Last known renewal' : 'Plan renews'] = gmdate('j M Y, H:i', (int) $status['plan_renews_at']) . ' UTC';
        if (!empty($status['plan_ends_at'])) $rows['Current plan ends'] = gmdate('j M Y, H:i', (int) $status['plan_ends_at']) . ' UTC';
        if (!empty($status['next_plan']) && !empty($status['next_plan_at'])) $rows['Next plan'] = ucfirst((string) $status['next_plan']) . ' · ' . gmdate('j M Y, H:i', (int) $status['next_plan_at']) . ' UTC';
        if ((isset($status['limits']['autoblock_per_day']) ? $status['limits']['autoblock_per_day'] : (isset($status['autoblock_limit']) ? $status['autoblock_limit'] : null)) === 'unlimited') {
            $rows['Automatic blocks today'] = 'Unlimited';
        } elseif (is_int(isset($usage['blocks_today']) ? $usage['blocks_today'] : null) && is_int(isset($usage['autoblock_limit']) ? $usage['autoblock_limit'] : null)) {
            $limit = $usage['autoblock_limit'];
            $rows['Automatic blocks today'] = max(0, $limit - $usage['blocks_today']) . ' of ' . $limit . ' automatic blocks left today.';
            if (!$card['attackActive'] && $limit > 0 && $usage['blocks_today'] < $limit) {
                $rows['Automatic blocks today'] .= ' After ' . $limit . ', some spam may get through until the daily reset.';
            }
        } else {
            $rows['Automatic blocks today'] = 'Unavailable';
        }
        if ((isset($usage['monthly_checks_unlimited']) ? $usage['monthly_checks_unlimited'] : null) === true) {
            $rows['Monthly checks'] = is_int(isset($usage['checks_this_month']) ? $usage['checks_this_month'] : null) ? $usage['checks_this_month'] . ' used (unlimited)' : 'Unlimited';
        } elseif (is_int(isset($usage['checks_this_month']) ? $usage['checks_this_month'] : null) && is_int(isset($usage['monthly_check_limit']) ? $usage['monthly_check_limit'] : null)) {
            $rows['Monthly checks'] = $usage['checks_this_month'] . ' of ' . $usage['monthly_check_limit'] . ' used';
        } else {
            $rows['Monthly checks'] = 'Unavailable';
        }
        if (!empty($usage['daily_resets_at'])) {
            $rows['Daily reset'] = gmdate('j M, H:i', (int) $usage['daily_resets_at']) . ' UTC';
        }
        if (!empty($usage['monthly_resets_at'])) {
            $rows['Monthly reset'] = gmdate('j M, H:i', (int) $usage['monthly_resets_at']) . ' UTC';
        }
        if (!empty($status['host']['plan_override'])) {
            $rows['Host override'] = ucfirst((string) $status['host']['plan_override']);
        }
        $rows['Last successful sync'] = (isset($card['checkedAt']) ? $card['checkedAt'] : 'Unavailable');
        $release = $card['release'];
        $releaseLabels = ['available' => 'Plugin update available', 'current' => 'Plugin up to date', 'ahead' => 'Ahead of the published release', 'stale' => 'Release information is out of date', 'unknown' => 'Release information unavailable'];
        $rows['Installed plugin'] = $card['installedVersion'] . ' · ' . (isset($releaseLabels[$release['state']]) ? $releaseLabels[$release['state']] : $releaseLabels['unknown']) . (isset($release['latest']) ? ' (' . $release['latest'] . ')' : '');
        return $rows;
    }

    public static function warnings(array $card)
    {
        if (!$card['connected']) {
            return ['Connect Forum Fortress to view account and protection details.'];
        }
        if ($card['stale']) {
            return ['Connection or usage information is out of date. Refresh to check your protection.'];
        }
        if ($card['attackActive']) {
            return ['Attack Mode temporarily overrides plan-limit blocking restrictions.'];
        }
        if (!$card['limited']) {
            return $card['active'] ? [] : ['Protection could not be confirmed. Refresh to check the connection.'];
        }
        $usage = (isset($card['status']['plan_enforcement']) ? $card['status']['plan_enforcement'] : []);
        $warnings = ['Protection limited. Some spam may get through until the relevant allowance resets.'];
        foreach (['autoblock_limit' => 'Daily automatic block allowance reached', 'daily_checks_limit' => 'Daily check allowance reached', 'monthly_checks_limit' => 'Monthly check allowance reached'] as $reason => $label) {
            if (in_array($reason, (isset($usage['reasons']) ? $usage['reasons'] : []), true)) {
                $resetKey = $reason === 'monthly_checks_limit' ? 'monthly_resets_at' : 'daily_resets_at';
                $reset = isset($usage[$resetKey]) ? $usage[$resetKey] : null;
                $warnings[] = $label . ($reset ? '. Resets ' . gmdate('j M, H:i', (int) $reset) . ' UTC.' : '.');
            }
        }
        if (strtolower((string) (isset($card['status']['plan']) ? $card['status']['plan'] : '')) === 'free') {
            $warnings[] = 'Upgrade your plan in the portal to increase your allowances and maintain full protection.';
        }
        return $warnings;
    }
}
