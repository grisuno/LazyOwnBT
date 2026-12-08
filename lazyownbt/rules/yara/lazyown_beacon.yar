rule LazyOwn_Beacon_Wire
{
    meta:
        description = "LazyOwn beacon HTTP wire artifacts (report, staging, results, HMAC header)"
        author = "LazyOwnBT"
        severity = "high"
        category = "c2"
        reference = "https://github.com/grisuno/LazyOwn"
    strings:
        $report = "/report/" ascii
        $stage = "/stage/beacon" ascii
        $signature = "X-Signature" ascii wide nocase
        $results = "/api/beacon_results/" ascii
        $menu = "/api/beacon_menu/" ascii
        $client = "lazyown_auto" ascii
        $brand = "lazyown" ascii nocase
    condition:
        ($signature and ($report or $stage or $results)) or
        $client or
        ($brand and 2 of ($report, $stage, $results, $menu))
}

rule LazyOwn_Implant_String
{
    meta:
        description = "LazyOwn implant markers in process or file content"
        author = "LazyOwnBT"
        severity = "medium"
        category = "implant"
    strings:
        $c2 = "lazyc2" ascii nocase
        $beacon = "beacon" ascii nocase
        $payload = "payload.json" ascii nocase
        $malleable = "c2_malleable_route" ascii nocase
    condition:
        $malleable or ($c2 and $payload) or ($beacon and $c2)
}
