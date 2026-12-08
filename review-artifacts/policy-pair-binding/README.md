# Policy-file identity and issuer binding

This review checks Sigstore Python PR 2000 at commit `697402428a4831fb61db0a117cedff5867367c89`. The additional tests are in `test/unit/internal/test_policy_pair_binding_review.py`.

The certificate comes from the repository's existing `bundle.txt` fixture. Two policy entries deliberately cross its identity and issuer: one has the matching identity with a different issuer, and the other has the matching issuer with a different identity. Verification rejects these entries in either order. Adding a complete matching pair succeeds in either order.

Four more cases check that the loader rejects a missing issuer or unknown key, whether the malformed entry comes before or after a matching entry. A final control deliberately constructs the wrong Cartesian-product policy in memory and confirms that it accepts the crossed pairs. This control illustrates the regression the negative cases guard against; the proposed loader does not perform that widening.

On Python 3.11.9 and Windows, all nine additional cases passed. The existing policy-file and verification-policy unit modules passed all 39 cases. Ruff checks and formatting passed for the additional test file.

Run from this checkout with the project's development dependencies installed:

```sh
python -m pytest test/unit/internal/test_policy_pair_binding_review.py --skip-online -q
python -m pytest test/unit/internal/test_policy_file.py test/unit/verify/test_policy.py --skip-online -q
```

These are offline policy-loading and certificate-policy tests. They do not exercise complete bundle verification, a live trust root, online infrastructure, or the full CLI. No new defect or full security approval is claimed.
