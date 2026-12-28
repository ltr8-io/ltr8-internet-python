"""
Network identifiers, read and written strictly by formats and judged by the standards: addresses
and networks (RFC 3986, RFC 4291, RFC 4632), EUIs, host names (RFC 1123, IDNA2008, RFC 3492), hosts
and ports, URI and IRI references (RFC 3986, RFC 3987), URI Templates (RFC 6570), and mailboxes
(RFC 5322).
"""

from . import (
    _address,
    _formats_address,
    _formats_host,
    _formats_text,
    _hostport,
    _mailbox,
    _name,
    _reference,
    _template,
)
from ._address import (
    address_text,
    is_ipv4_network,
    is_ipv6_network,
    network_text,
    parse_ipv4_network,
    parse_ipv6_network,
    try_parse_ipv4_network,
    try_parse_ipv6_network,
)
from ._errors import (
    AddressConstraintError,
    AddressParserError,
    AddressReason,
    AddressSyntaxError,
    Constraint,
    EuiReason,
    EuiSyntaxError,
    ExpansionReason,
    HostNameConstraintError,
    HostParserError,
    HostPortConstraintError,
    HostPortParserError,
    HostPortReason,
    HostPortSyntaxError,
    HostReason,
    HostSyntaxError,
    InternetConstraintError,
    InternetError,
    InternetSyntaxError,
    InternetTextError,
    InternetTextReason,
    IriConstraintError,
    IriParserError,
    IriReason,
    IriSyntaxError,
    MailboxConstraintError,
    MailboxParserError,
    MailboxReason,
    MailboxSyntaxError,
    NetworkConstraintError,
    NetworkParserError,
    NetworkReason,
    NetworkSyntaxError,
    PunycodeError,
    PunycodeLimit,
    PunycodeLimitError,
    PunycodeReason,
    PunycodeSyntaxError,
    UriTemplateConstraintError,
    UriTemplateExpansionError,
    UriTemplateParserError,
    UriTemplateReason,
    UriTemplateSyntaxError,
)
from ._formats_address import (
    EuiFormat,
    Ipv4AddressFormat,
    Ipv4NetworkFormat,
    Ipv6AddressFormat,
    Ipv6NetworkFormat,
)
from ._formats_host import HostFormat, HostNameFormat, HostPortFormat
from ._formats_text import IriFormat, MailboxFormat, UriTemplateFormat
from ._hostport import HostPort
from ._mailbox import Mailbox
from ._name import (
    Host,
    HostName,
    decode_punycode,
    encode_punycode,
    idna_bidi_violation,
    idna_character_violation,
    idna_has_right_to_left,
    idna_property,
    try_decode_punycode,
)
from ._octets import Octets
from ._reference import Iri
from ._template import UriTemplate

__all__ = [
    "AddressConstraintError",
    "AddressParserError",
    "AddressReason",
    "AddressSyntaxError",
    "Constraint",
    "EuiFormat",
    "EuiReason",
    "EuiSyntaxError",
    "ExpansionReason",
    "Host",
    "HostFormat",
    "HostName",
    "HostNameConstraintError",
    "HostNameFormat",
    "HostParserError",
    "HostPort",
    "HostPortConstraintError",
    "HostPortFormat",
    "HostPortParserError",
    "HostPortReason",
    "HostPortSyntaxError",
    "HostReason",
    "HostSyntaxError",
    "InternetConstraintError",
    "InternetError",
    "InternetSyntaxError",
    "InternetTextError",
    "InternetTextReason",
    "Ipv4AddressFormat",
    "Ipv4NetworkFormat",
    "Ipv6AddressFormat",
    "Ipv6NetworkFormat",
    "Iri",
    "IriConstraintError",
    "IriFormat",
    "IriParserError",
    "IriReason",
    "IriSyntaxError",
    "Mailbox",
    "MailboxConstraintError",
    "MailboxFormat",
    "MailboxParserError",
    "MailboxReason",
    "MailboxSyntaxError",
    "NetworkConstraintError",
    "NetworkParserError",
    "NetworkReason",
    "NetworkSyntaxError",
    "Octets",
    "PunycodeError",
    "PunycodeLimit",
    "PunycodeLimitError",
    "PunycodeReason",
    "PunycodeSyntaxError",
    "UriTemplate",
    "UriTemplateConstraintError",
    "UriTemplateExpansionError",
    "UriTemplateFormat",
    "UriTemplateParserError",
    "UriTemplateReason",
    "UriTemplateSyntaxError",
    "address_text",
    "decode_punycode",
    "encode_punycode",
    "idna_bidi_violation",
    "idna_character_violation",
    "idna_has_right_to_left",
    "idna_property",
    "is_ipv4_network",
    "is_ipv6_network",
    "network_text",
    "parse_ipv4_network",
    "parse_ipv6_network",
    "try_decode_punycode",
    "try_parse_ipv4_network",
    "try_parse_ipv6_network",
]

# Each public name, and each public class nested in a class of them, a format's ``ReadRefusal`` and
# ``WriteRefusal``, names this package as its module, which with its ``__qualname__`` finds it.
_waiting = [globals()[_name_of] for _name_of in __all__]
while _waiting:
    _object = _waiting.pop()
    if getattr(_object, "__module__", "").startswith(__name__ + "."):
        _object.__module__ = __name__
        if isinstance(_object, type):
            _waiting += [
                _inner
                for _attribute, _inner in vars(_object).items()
                if not _attribute.startswith("_") and isinstance(_inner, type)
            ]
del _object, _waiting
del _address, _formats_address, _formats_host, _formats_text
del _hostport, _mailbox, _name, _reference, _template
