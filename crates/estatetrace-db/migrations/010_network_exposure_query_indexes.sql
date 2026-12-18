CREATE INDEX IF NOT EXISTS idx_net_exp_outcome_name_resource
    ON network_exposure_findings(outcome, name, resource_id);
