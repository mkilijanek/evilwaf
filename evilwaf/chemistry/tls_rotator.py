import random
import tls_client
from dataclasses import dataclass, field
from typing import ClassVar, Optional, Tuple, Dict, List

class TLSIdentifierError(ValueError):
    """Raised at startup when the rotator names a client_identifier the installed
    tls-client does not recognise, instead of failing one request in N later."""


def library_identifiers() -> Optional[frozenset]:
    """The installed tls-client's own runtime identifier set, if it publishes one.

    tls-client 2.x exposes ``settings.CLIENT_IDENTIFIERS`` and rejects anything
    else. 1.x publishes no runtime set (its typing Literal is not the backend's
    real list), so None means "cannot validate", not "all valid".
    """
    settings = getattr(tls_client, "settings", None)
    names = getattr(settings, "CLIENT_IDENTIFIERS", None)
    return frozenset(names) if names else None


@dataclass
class TLSFingerprinter:

    _session_counter: int = field(default=0, init=False, repr=False)
    _last_identifier: Optional[str] = field(default=None, init=False, repr=False)

    identifiers: List[str] = field(default_factory=lambda: [
        "chrome_120",
        "chrome_117",
        "chrome_124",
        "chrome_131",
        "chrome_133",
        "firefox_123",
        "firefox_120",
        "firefox_117",
        "safari_ios_17_0",
        "safari_16_0",
        "opera_90",
        "opera_89",
    ])

    custom_profiles: List[Dict] = field(default_factory=lambda: [
        {
            "name": "chrome_android",
            "client_identifier": "chrome_120",
            "random_tls_extension_order": True,
            "force_http1": False,
            "alpn_protocols": [
                "h2",
                "http/1.1"
            ],
            "signature_algorithms": [
                "ECDSAWithP256AndSHA256",
                "PSSWithSHA256",
                "PKCS1WithSHA256",
                "ECDSAWithP384AndSHA384",
                "PSSWithSHA384",
                "PKCS1WithSHA384",
                "PSSWithSHA512",
                "PKCS1WithSHA512",
            ]
        },
        {
            "name": "firefox_linux",
            "client_identifier": "firefox_123",
            "random_tls_extension_order": False,
            "force_http1": False,
            "alpn_protocols": [
                "h2",
                "http/1.1"
            ],
            "signature_algorithms": [
                "ECDSAWithP256AndSHA256",
                "PSSWithSHA256",
                "PKCS1WithSHA256",
                "ECDSAWithP384AndSHA384",
                "PSSWithSHA384",
                "PKCS1WithSHA384",
                "PSSWithSHA512",
                "PKCS1WithSHA512",
            ]
        },
        {
            "name": "safari_ios",
            "client_identifier": "safari_ios_18_5",
            "random_tls_extension_order": False,
            "force_http1": False,
            "alpn_protocols": [
                "h2",
                "h2c",
                "http/1.1"
            ],
            "signature_algorithms": [
                "ECDSAWithP256AndSHA256",
                "PSSWithSHA256",
                "PKCS1WithSHA256",
                "ECDSAWithP384AndSHA384",
                "ECDSAWithP521AndSHA512",
                "PSSWithSHA384",
                "PSSWithSHA512",
                "PKCS1WithSHA384",
                "PKCS1WithSHA512",
            ]
        },
        {
            "name": "edge_windows",
            "client_identifier": "chrome_146",
            "random_tls_extension_order": True,
            "force_http1": False,
            "alpn_protocols": [
                "h2",
                "http/1.1"
            ],
            "signature_algorithms": [
                "ECDSAWithP256AndSHA256",
                "PSSWithSHA256",
                "PKCS1WithSHA256",
                "ECDSAWithP384AndSHA384",
                "PSSWithSHA384",
                "PKCS1WithSHA384",
                "PSSWithSHA512",
                "PKCS1WithSHA512",
            ]
        },
    ])

    def __post_init__(self) -> None:
        self.validate_identifiers()

    # TCP profile name -> tls-client identifier. 2.x has no Edge identifiers
    # (Edge shares Chromium's TLS) and no desktop Safari newer than 16.0.
    TCP_PAIRING: ClassVar[Dict[str, str]] = {
        "chrome": "chrome_150",
        "firefox": "firefox_148",
        "safari": "safari_16_0",
        "edge": "chrome_150",
        "windows11": "chrome_150",
        "macos": "safari_16_0",
        "linux": "firefox_148",
        "android": "chrome_146",
        "ios": "safari_ios_18_5",
    }

    def required_identifiers(self) -> List[str]:
        names = list(self.identifiers)
        names.extend(p["client_identifier"] for p in self.custom_profiles)
        names.extend(self.TCP_PAIRING.values())
        return sorted(set(names))

    def validate_identifiers(self) -> None:
        supported = library_identifiers()
        if supported is None:
            return
        unknown = [n for n in self.required_identifiers() if n not in supported]
        if unknown:
            raise TLSIdentifierError(
                "tls-client does not recognise these client_identifier values: "
                + ", ".join(unknown)
                + ". Update chemistry/tls_rotator.py to names the installed "
                "version supports (see #81)."
            )

    def _make_session(
        self,
        identifier: str,
        random_ext_order: bool = True
    ) -> tls_client.Session:
        self._session_counter += 1
        return tls_client.Session(
            client_identifier=identifier,
            random_tls_extension_order=random_ext_order
        )

    def get_session(
        self,
        identifier: Optional[str] = None
    ) -> Tuple[tls_client.Session, str]:
        if identifier is not None:
            if identifier not in self.identifiers:
                # Silently substituting a random fingerprint hid typos and made
                # a pinned profile non-reproducible.
                raise ValueError(
                    f"unknown TLS identifier {identifier!r}; "
                    f"choose one of {sorted(self.identifiers)}"
                )
            self._last_identifier = identifier
            return self._make_session(identifier), identifier
        chosen = random.choice(self.identifiers)
        self._last_identifier = chosen
        return self._make_session(chosen), chosen

    def rotate(self) -> Tuple[tls_client.Session, str]:
        pool = self.identifiers.copy()
        if self._last_identifier in pool:
            pool.remove(self._last_identifier)
        chosen = random.choice(pool)
        self._last_identifier = chosen
        self._session_counter += 1
        return self._make_session(chosen), chosen

    def get_custom_session(
        self,
        profile_name: Optional[str] = None
    ) -> Tuple[tls_client.Session, str]:
        if profile_name:
            match = next(
                (p for p in self.custom_profiles if p["name"] == profile_name),
                None
            )
        else:
            match = random.choice(self.custom_profiles)

        if not match:
            return self.rotate()

        session = tls_client.Session(
            client_identifier=match["client_identifier"],
            random_tls_extension_order=match["random_tls_extension_order"]
        )
        self._last_identifier = match["name"]
        self._session_counter += 1
        return session, match["name"]

    def paired_with_tcp(self, tcp_profile_name: str) -> Tuple[tls_client.Session, str]:
        mapping = self.TCP_PAIRING
        identifier = mapping.get(tcp_profile_name)
        if not identifier:
            return self.rotate()
        self._last_identifier = identifier
        return self._make_session(identifier, random_ext_order=True), identifier

    def per_request_session(self) -> Dict:
        session, identifier = self.rotate()
        return {
            "session": session,
            "identifier": identifier,
            "session_count": self._session_counter
        }