"""Regression checks for policy-file identity/issuer binding."""

from itertools import product

import pytest

from sigstore._internal.policy_file import PolicyFileError, load_policy
from sigstore.errors import VerificationError
from sigstore.verify import policy

IDENTITY = "a@tny.town"
ISSUER = "https://github.com/login/oauth"
OTHER_IDENTITY = "nobody@example.com"
OTHER_ISSUER = "https://accounts.google.com"


def write_policy(tmp_path, entries):
    path = tmp_path / "policy.toml"
    path.write_text(
        "\n".join(
            f'[[any-of]]\nidentity = "{identity}"\nissuer = "{issuer}"\n'
            for identity, issuer in entries
        ),
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("include_match", [False, True])
def test_identity_and_issuer_must_match_same_entry(
    tmp_path, signing_bundle, reverse, include_match
):
    _, bundle = signing_bundle("bundle.txt")
    entries = [(IDENTITY, OTHER_ISSUER), (OTHER_IDENTITY, ISSUER)]
    if include_match:
        entries.append((IDENTITY, ISSUER))
    if reverse:
        entries.reverse()
    loaded = load_policy(write_policy(tmp_path, entries))
    if include_match:
        loaded.verify(bundle.signing_certificate)
    else:
        with pytest.raises(VerificationError, match="0 of 2 policies succeeded"):
            loaded.verify(bundle.signing_certificate)


@pytest.mark.parametrize("invalid_first", [False, True])
@pytest.mark.parametrize(
    "invalid",
    [
        '[[any-of]]\nidentity = "x"\n',
        '[[any-of]]\nidentity = "x"\nissuer = "y"\nunknown = true\n',
    ],
)
def test_entire_policy_validated_before_matching(
    tmp_path, signing_bundle, invalid_first, invalid
):
    _, bundle = signing_bundle("bundle.txt")
    valid = f'[[any-of]]\nidentity = "{IDENTITY}"\nissuer = "{ISSUER}"\n'
    path = tmp_path / "policy.toml"
    path.write_text(
        invalid + valid if invalid_first else valid + invalid, encoding="utf-8"
    )
    with pytest.raises(PolicyFileError):
        loaded = load_policy(path)
        loaded.verify(bundle.signing_certificate)


def test_cross_product_mutation_would_accept_crossed_pairs(tmp_path, signing_bundle):
    """Show why the cross-pair negative control is security-relevant.

    This deliberately constructs the wrong policy in memory. It does not
    modify the implementation or assert that the proposed loader has this bug.
    """
    _, bundle = signing_bundle("bundle.txt")
    crossed = [(IDENTITY, OTHER_ISSUER), (OTHER_IDENTITY, ISSUER)]
    loaded = load_policy(write_policy(tmp_path, crossed))
    with pytest.raises(VerificationError):
        loaded.verify(bundle.signing_certificate)
    widened = policy.AnyOf(
        [
            policy.Identity(identity=identity, issuer=issuer)
            for identity, issuer in product(
                [item[0] for item in crossed], [item[1] for item in crossed]
            )
        ]
    )
    widened.verify(bundle.signing_certificate)
