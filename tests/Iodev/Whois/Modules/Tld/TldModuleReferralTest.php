<?php

declare(strict_types=1);

namespace Iodev\Whois\Modules\Tld;

use Iodev\Whois\Factory;
use Iodev\Whois\Loaders\FakeReferralLoader;
use PHPUnit\Framework\TestCase;

class TldModuleReferralTest extends TestCase
{
    public function testFollowsReferralToRegistrar()
    {
        $loader = new FakeReferralLoader(["whois.registry.net" => "whois.first.net"]);
        $info = self::loadInfo($loader);

        self::assertSame(["whois.registry.net", "whois.first.net"], $loader->requestedHosts);
        self::assertSame("Registrar at whois.first.net", $info->registrar);
    }

    public function testStopsWhenTwoServersReferToEachOther()
    {
        $loader = new FakeReferralLoader([
            "whois.registry.net" => "whois.first.net",
            "whois.first.net" => "whois.second.net",
            "whois.second.net" => "whois.first.net",
        ]);
        $info = self::loadInfo($loader);

        self::assertSame(["whois.registry.net", "whois.first.net", "whois.second.net"], $loader->requestedHosts);
        self::assertSame("Registrar at whois.second.net", $info->registrar);
    }

    public function testStopsWhenReferralsNeverRepeat()
    {
        $referrals = ["whois.registry.net" => "whois1.net"];
        for ($i = 1; $i < 30; $i++) {
            $referrals["whois$i.net"] = "whois" . ($i + 1) . ".net";
        }
        $loader = new FakeReferralLoader($referrals);
        $info = self::loadInfo($loader);

        self::assertSame(["whois.registry.net", "whois1.net", "whois2.net", "whois3.net"], $loader->requestedHosts);
        self::assertSame("Registrar at whois3.net", $info->registrar);
    }

    public function testAsksRegistrarOnceAfterStrictQuery()
    {
        $loader = new FakeReferralLoader([
            "whois.registry.net" => "whois.first.net",
            "whois.first.net" => "whois.first.net",
        ]);
        $loader->strictOnlyHost = "whois.registry.net";
        $info = self::loadInfo($loader);

        self::assertSame(["whois.registry.net", "whois.registry.net", "whois.first.net"], $loader->requestedHosts);
        self::assertSame("Registrar at whois.first.net", $info->registrar);
    }

    public function testIgnoresReferralFromCentralizedServer()
    {
        $loader = new FakeReferralLoader(["whois.registry.net" => "whois.first.net"]);
        $info = self::loadInfo($loader, true);

        self::assertSame(["whois.registry.net"], $loader->requestedHosts);
        self::assertSame("Registrar at whois.registry.net", $info->registrar);
    }

    private static function loadInfo(FakeReferralLoader $loader, bool $centralized = false): TldInfo
    {
        $module = new TldModule($loader);
        $module->addServers([
            new TldServer(".com", "whois.registry.net", $centralized, Factory::get()->createTldParser()),
        ]);

        return $module->loadDomainInfo("domain.com");
    }
}
