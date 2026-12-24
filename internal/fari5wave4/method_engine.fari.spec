generator clique_bounds
    kind int_range
    output Int64
    min_int 1
    max_int 32
end

property triangle_has_one_clique
    forall _k: Int64 from clique_bounds
    invariant spec_cliques_triangle() == 1
    max_cases 8
    shrink_max_steps 4
end

scenario method_core_checks
    entry is_valid_kind
    seed 42
    event at 0ms call "numerical"
    assert kind_ok is_valid_kind("numerical") == true
    assert kind_bad is_valid_kind("unknown") == false
    assert drift_glob spec_drift_match(".debug_info") == true
    assert drift_exact spec_drift_match("build_id") == true
    assert drift_miss spec_drift_match(".text") == false
    assert cliques_tri spec_cliques_triangle() == 1
    assert cliques_two spec_cliques_two() == 2
    assert num_match spec_num_match() == true
    assert stat_indet spec_stat_indet() == true
    assert exact_cl spec_exact_cluster_cnt() == 2
end
