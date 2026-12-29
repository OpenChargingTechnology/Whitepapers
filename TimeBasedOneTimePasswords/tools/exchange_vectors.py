"""Exchange profiles for the conformance suite. Only public test data."""
import json


def profiles(generate):
    secret = "secure!Charging!"
    base = {"sharedSecret": secret}
    config = []

    def case(name, fields, expected):
        config.append({"id": name, "json": json.dumps(base | fields),
                       "expected": None if expected is None else base | expected})

    case("config-defaults", {}, {})
    case("config-legacy-double", {"validityTime": 30.0}, {"validityTime": 30})
    case("config-legacy-length", {"totpLength": 8}, {"length": 8})
    custom = {"validityTime": 60, "length": 16, "alphabet": "0123456789",
              "hashAlgorithm": "sha384", "tlsChannelBinding": True}
    case("config-full", custom, custom)
    for name, fields in [
        ("zero", {"validityTime": 0}), ("fraction", {"validityTime": 1.5}),
        ("negative", {"validityTime": -1}), ("short", {"length": 3}),
        ("collision", {"length": 10, "totpLength": 10}),
        ("algorithm", {"hashAlgorithm": "unknown"})
    ]:
        case("config-reject-" + name, fields, None)

    clock = 1716423785000
    token = generate(secret, clock, length=8)["current"]
    def url(name, path, result):
        return {"id": name, "template": "https://qr.example/" + path,
                "expected": "https://qr.example/" + result,
                "params": {"version": "1", "chargingStationId": "CS42",
                           "evseId": "2", "evRoamingEVSEId": "DE%2AABC%2AE42"},
                "config": base | {"length": 8}, "timestamp": clock}

    return {
        "config": config,
        "url-template": [
            url("url-aliases", "{EVSEID}/{evRoamingEVSEId}", "2/DE%2AABC%2AE42"),
            url("url-repeat", "{ToTp}/{TOTP}", token + "/" + token),
            url("url-optional", "{connectorId}?ref={other}", "?ref={other}"),
        ],
        "ocpp-v1": [
            url("c25-station", "{totp}/{version}/{chargingstationid}/{evse}", token + "/1/CS42/2"),
            url("c25-roaming", "{roamingevseid}?t={totp}", "DE%2AABC%2AE42?t=" + token),
        ],
    }
