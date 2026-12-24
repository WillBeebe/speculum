generator sha_lens
    kind int_range
    output Int64
    min_int 0
    max_int 96
end

property sha256_expected_len_64
    forall k: Int64 from sha_lens
    invariant spec_alg_len_check(k)
    max_cases 24
    shrink_max_steps 4
end

scenario interop_core_checks
    entry is_valid_cdx_component_type
    seed 42
    event at 0ms call "application"
    assert cdx_app is_valid_cdx_component_type("application") == true
    assert cdx_bad is_valid_cdx_component_type("bogus") == false
    assert alg_sha256 spec_alg_is("SHA-256", "sha256") == true
    assert alg_blake3 spec_alg_is("BLAKE3", "blake3") == true
    assert alg_git spec_alg_is("git_commit", "gitCommit") == true
    assert uuid_ok spec_uuid_ok("urn:uuid:12345678-1234-5678-9abc-123456789abc") == true
    assert uuid_bad spec_uuid_ok("urn:uuid:not-a-uuid") == false
    assert ref_ok spec_digest_ref_ok("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == true
    assert ref_bad spec_digest_ref_ok("sha256:0123") == false
    assert spdx3_ctx is_spdx30_context_url("https://spdx.org/rdf/3.0.0/spdx-context.jsonld") == true
    assert env_len spec_env_claims_len() == 2
end
