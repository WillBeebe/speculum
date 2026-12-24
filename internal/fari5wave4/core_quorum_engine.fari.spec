generator g_idx
    kind int_range
    output Int64
    min_int 0
    max_int 4
end

property verdict_checks
    forall k: Int64 from g_idx
    invariant spec_verdict_len_check(k)
    max_cases 16
    shrink_max_steps 4
end

scenario core_quorum_checks
    entry is_valid_verdict
    seed 42
    event at 0ms call "reproduced"
    assert v_ok is_valid_verdict("reproduced") == true
    assert v_bad is_valid_verdict("bogus") == false
    assert st_ok spec_status_is("reproduced", "ok") == true
    assert st_att spec_status_is("signed_mismatch", "attention") == true
    assert st_err spec_status_is("revoked", "error") == true
    assert lc_rev spec_lifecycle_revoked_beats_expired() == true
    assert q_indep spec_quorum_indep_fail() == true
    assert ts_ok spec_tessera_valid() == true
    assert w4_b5 spec_wave4_b5_extra() == true
end
