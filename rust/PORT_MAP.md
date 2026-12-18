# Port map: headscale

4 of 63 units have a Rust port; no original changed since it was recorded.

## Ports

| Unit | Crate | In Rust | Kept in the original | Cases | Last diff | Original | Last change |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| `hscontrol/capver/` | `rust/capver-rs` | `TailscaleLatestMajorMinor` | `FirstPeerMutationOnly`, `CanOldCodeBeCleanedUp`, `TailscaleVersion`, `CapabilityVersion` | 29 | 29/29 | unchanged | none |
| `hscontrol/dns/` | `rust/dns-rs` | `ProviderNames`, `SettingNames`, `IsProviderSetting`, `IsProviderMapSetting` | `NewChallenges`, `NewExtraRecordsManager`, `ReadExtraRecordsFromPath`, `ParseExtraRecords`, `AwaitTXT`, `NewProvider` | 694 | 694/694 | unchanged | none |
| `hscontrol/types/` | `rust/types-rs` | `DefaultBatcherWorkers`, `DefaultBatcherWorkersFor`, `DefaultChallengeResolvers`, `CredentialPrefixes`, `SecretFronts`, `HideSecrets`, `PortFromAddr`, `ValidateGivenName`, `ResolveSecret`, `ValidateUserText`, `ValidateEmail`, `ValidateProfilePicURL`, `CleanIdentifier` | `NewAuthID`, `MustAuthID`, `AuthIDFromString`, `NewAuthRequest`, `NewRegisterAuthRequest`, `NewSSHCheckAuthRequest`, `ServeExitCode`, `ConfigErrors`, `ConfigTree`, `ConfigFields`, `ConfigValueDoc`, `CutCredentialPrefix`, `ExplainBindError`, `ParseNodeID`, `MustParseNodeID`, `RenameNodeCommand`, `ExpireNodeCommand`, `RouteRanges`, `ValidateExpiry`, `ValidateHostinfo`, `EndpointsChanged`, `SelfHostinfo`, `PeerHostinfo`, `ExpiredAt` | 1866 | 1866/1866 | unchanged | none |
| `hscontrol/util/` | `rust/util-rs` | `ValidateUsername`, `AbsolutePath`, `EnsureDir`, `TailscaleVersionNewerOrEqual` | `ParseIPSet`, `ParseIPRange`, `GetIPPrefixEndpoints`, `StringToIPPrefix`, `CheckRouteMasked`, `IPSetAddrIter`, `UnmarshalByExt`, `UnmarshalByExtStrict`, `UnmarshalAs`, `ReadFileByExt`, `ParseFileMode`, `LogErr`, `TSLogfWrapper`, `NewDBLogWrapper`, `SocketDialer`, `PrefixesToString`, `MustStringsToPrefixes`, `HasInternetDestination`, `IPSetSubsetOf`, `YesNo`, `SDNotify`, `ParseLoginURLFromCLILogin`, `ParseTraceroute`, `IsCI`, `GenerateRegistrationKey`, `WalkErrTree`, `ScalarText`, `WatchFile` | 962 | 962/962 | unchanged | none |

## Not ported yet

In the order `analyze` suggests.

| Unit | Status | Lines | Exports | Readiness |
| --- | --- | ---: | ---: | ---: |
| `integration/integrationutil/` | caution | 244 | 9 | 44 |
| `integration/k3sic/` | caution | 524 | 5 | 39 |
| `hscontrol/policy/v2/` | caution | 7594 | 8 | 0 |
| `client/` | caution | 381 | 3 | 24 |
| `cmdline/table/` | caution | 1639 | 14 | 0 |
| `cmdline/command/` | caution | 4119 | 15 | 0 |
| `hscontrol/config/` | caution | 3836 | 27 | 0 |
| `hscontrol/policy/policyutil/` | caution | 103 | 1 | 85 |
| `hscontrol/scope/` | caution | 81 | 4 | 100 |
| `cmdline/argtest/` | caution | 47 | 4 | 92 |
| `hscontrol/policy/matcher/` | caution | 127 | 4 | 68 |
| `hscontrol/dns/dnstest/` | ready | 102 | 0 | 81 |
| `tools/configgen/files/` | ready | 64 | 0 | 85 |
| `hscontrol/util/zlog/zf/` | ready | 164 | 0 | 91 |
| `cmdline/reader/` | caution | 384 | 6 | 50 |
| `hscontrol/db/sqliteconfig/` | caution | 176 | 3 | 85 |
| `hscontrol/policy/` | caution | 141 | 7 | 67 |
| `client/shape/` | caution | 245 | 3 | 58 |
| `hscontrol/derp/` | caution | 265 | 4 | 46 |
| `cmd/gen-openapi/` | ready | 52 | 0 | 93 |
| `hscontrol/types/change/` | caution | 445 | 29 | 54 |
| `tools/configgen/` | ready | 203 | 0 | 52 |
| `cmd/headscale/` | ready | 69 | 0 | 76 |
| `cmd/vendorhash/` | ready | 149 | 0 | 81 |
| `hscontrol/offline/` | caution | 244 | 2 | 66 |
| `hscontrol/assets/` | ready | 7 | 0 | 100 |
| `hscontrol/util/zlog/` | caution | 104 | 3 | 73 |
| `cmd/headscale/mockoidc/` | caution | 134 | 1 | 68 |
| `cmdline/duration/` | caution | 58 | 1 | 78 |
| `cmdline/script/` | caution | 45 | 1 | 87 |
| `cmd/dev/` | ready | 204 | 0 | 76 |
| `integration/wasmic/wasmclient/` | ready | 67 | 0 | 78 |
| `integration/tsric/` | caution | 233 | 8 | 51 |
| `cmd/mapresponses/` | ready | 53 | 0 | 74 |
| `integration/dsic/` | caution | 268 | 6 | 46 |
| `tools/capver/` | caution | 323 | 0 | 33 |
| `hscontrol/types/testcapture/` | caution | 451 | 5 | 23 |
| `hscontrol/templates/` | caution | 889 | 18 | 39 |
| `integration/` | caution | 2158 | 5 | 0 |
| `cmdline/` | caution | 993 | 6 | 0 |
| `hscontrol/mapper/` | caution | 1686 | 3 | 0 |
| `hscontrol/derp/server/` | caution | 323 | 4 | 18 |
| `hscontrol/api/headscale/v0/` | caution | 5308 | 7 | 0 |
| `hscontrol/state/` | caution | 5969 | 4 | 0 |
| `hscontrol/servertest/` | caution | 1260 | 43 | 0 |
| `cmd/headscale/cli/command/` | caution | 1727 | 13 | 0 |
| `hscontrol/db/` | caution | 3962 | 48 | 0 |
| `integration/dockertestutil/` | caution | 734 | 30 | 0 |
| `integration/hsic/` | caution | 1241 | 22 | 0 |
| `integration/tsic/` | caution | 1213 | 24 | 0 |
| `hscontrol/api/v1/` | caution | 2202 | 5 | 0 |
| `hscontrol/api/v2/` | caution | 2093 | 7 | 0 |
| `integration/androidic/` | caution | 721 | 2 | 0 |
| `cmd/headscale/cli/` | caution | 2965 | 1 | 0 |
| `hscontrol/` | caution | 5080 | 9 | 0 |
| `cmd/hi/` | caution | 1885 | 1 | 0 |
| `gen/client/headscale/v0/` | caution | 16836 | 98 | 0 |
| `gen/client/v2/` | caution | 4353 | 62 | 0 |
| `tools/bump/` | caution | 3225 | 0 | 0 |

Regenerate with `rust-anything map --write`. Commit this file: when the original changes upstream, the next map marks every port whose recording it outdated.
