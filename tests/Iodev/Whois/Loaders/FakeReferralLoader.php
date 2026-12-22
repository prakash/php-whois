<?php

declare(strict_types=1);

namespace Iodev\Whois\Loaders;

use LogicException;

class FakeReferralLoader implements ILoader
{
    private const MAX_REQUESTS = 20;

    /** @var string[] */
    public $requestedHosts = [];

    /** @var string */
    public $strictOnlyHost = "";

    /** @var string[] */
    private $referrals;

    /**
     * @param string[] $referrals Referred host by asked host
     */
    public function __construct(array $referrals)
    {
        $this->referrals = $referrals;
    }

    public function loadText($whoisHost, $query)
    {
        $this->requestedHosts[] = $whoisHost;

        // The module catches ConnectionException, so a loop needs another type to fail the test
        if (count($this->requestedHosts) > self::MAX_REQUESTS) {
            throw new LogicException("Endless referrals");
        }

        $isStrict = $query[0] === "=";
        if ($whoisHost === $this->strictOnlyHost && !$isStrict) {
            return "No match";
        }

        return implode("\n", [
            "Domain Name: domain.com",
            "Registrar: Registrar at $whoisHost",
            "Registrar WHOIS Server: " . ($this->referrals[$whoisHost] ?? ""),
            "Creation Date: 2020-01-01T00:00:00Z",
            "Name Server: ns1.domain.com",
        ]);
    }
}
