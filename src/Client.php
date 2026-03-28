<?php

namespace BlessingSkin\AuthService;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;

/**
 * OAuth 客户端模型
 *
 * 此模型表示一个 OAuth 客户端应用，包含客户端 ID、密钥和重定向 URI 等信息
 * 客户端由管理员创建和管理，属于整个网站
 */
class Client extends Model
{
    /**
     * 与模型关联的数据表
     *
     * @var string
     */
    protected $table = 'oauth_clients';

    /**
     * 可批量赋值的属性
     *
     * @var array
     */
    protected $fillable = [
        'user_id',
        'name',
        'client_id',
        'client_secret',
        'secret',
        'provider',
        'redirect_uri',
        'redirect',
        'description',
        'personal_access_client',
        'password_client',
        'revoked',
    ];

    /**
     * 模型的启动方法
     *
     * @return void
     */
    protected static function boot()
    {
        parent::boot();

        static::creating(function ($client) {
            if (empty($client->attributes['client_id'] ?? null) && empty($client->client_id)) {
                $client->client_id = Str::random(40);
            }

            if (empty($client->attributes['client_secret'] ?? null) && empty($client->attributes['secret'] ?? null)) {
                $client->client_secret = Str::random(100);
            }
        });

        static::saving(function ($client) {
            $clientSecret = $client->attributes['client_secret'] ?? null;
            $secret = $client->attributes['secret'] ?? null;
            $redirectUri = $client->attributes['redirect_uri'] ?? null;
            $redirect = $client->attributes['redirect'] ?? null;

            if (empty($clientSecret) && !empty($secret)) {
                $client->client_secret = $secret;
            }

            if (empty($secret) && !empty($clientSecret)) {
                $client->secret = $clientSecret;
            }

            if (empty($redirectUri) && !empty($redirect)) {
                $client->redirect_uri = $redirect;
            }

            if (empty($redirect) && !empty($redirectUri)) {
                $client->redirect = $redirectUri;
            }
        });
    }

    public function getClientIdAttribute($value)
    {
        return $value ?: (isset($this->attributes['id']) ? (string) $this->attributes['id'] : null);
    }

    public function getClientSecretAttribute($value)
    {
        return $value ?: ($this->attributes['secret'] ?? null);
    }

    public function setClientSecretAttribute($value)
    {
        $this->attributes['client_secret'] = $value;
        $this->attributes['secret'] = $value;
    }

    public function getRedirectUriAttribute($value)
    {
        return $value ?: ($this->attributes['redirect'] ?? null);
    }

    public function setRedirectUriAttribute($value)
    {
        $this->attributes['redirect_uri'] = $value;
        $this->attributes['redirect'] = $value;
    }

    public static function findActiveByIdentifier(string $identifier): ?self
    {
        return static::query()
            ->where('revoked', false)
            ->where(function ($query) use ($identifier) {
                $query->where('client_id', $identifier);

                if (ctype_digit($identifier)) {
                    $query->orWhere('id', (int) $identifier);
                }
            })
            ->first();
    }

    public static function authenticateActive(string $identifier, string $secret): ?self
    {
        $client = static::findActiveByIdentifier($identifier);
        if ($client === null) {
            return null;
        }

        $storedSecret = $client->client_secret;
        if ($storedSecret === null || $storedSecret === '') {
            return null;
        }

        return hash_equals($storedSecret, $secret) ? $client : null;
    }

    // 移除了 user() 方法，因为客户端不再属于特定用户

    /**
     * 获取此客户端的授权码
     *
     * @return \Illuminate\Database\Eloquent\Relations\HasMany
     */
    public function authCodes()
    {
        return $this->hasMany(AuthCode::class);
    }

    /**
     * 获取此客户端的访问令牌
     *
     * @return \Illuminate\Database\Eloquent\Relations\HasMany
     */
    public function tokens()
    {
        return $this->hasMany(Token::class);
    }
}
