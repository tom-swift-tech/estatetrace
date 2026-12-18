export interface DualTime {
  event_time: string | null;
  observation_time: string;
}

export interface ResourceObservation {
  id: string;
  provider: string;
  resource_id: string;
  tenant_id: string;
  subscription_id: string;
  resource_type: string;
  name: string;
  location: string | null;
  resource_group: string | null;
  tags: Record<string, unknown>;
  properties: Record<string, unknown>;
  scan_id: string;
  observation_time: string;
  evidence_available: boolean;
  lifecycle_epoch: number;
}

export interface ClassificationResult {
  environment: "prod" | "nonprod" | "unknown";
  winning_rule_id: string | null;
  conflicting: boolean;
  missing_tag: boolean;
  reason: string;
}

export interface ChangeEvent {
  id: string;
  resource_id: string;
  subscription_id: string;
  source_event_id: string | null;
  label: string;
  times: DualTime;
  before: Record<string, unknown> | null;
  after: Record<string, unknown> | null;
  property_diffs: Record<string, { before?: unknown; after?: unknown } | unknown>;
}

export interface Evaluation {
  id: string;
  observation_id: string;
  resource_id: string;
  control_id: string;
  control_revision: string;
  outcome: "pass" | "fail" | "unknown" | "inapplicable";
  severity: string;
  evidence: {
    field?: string;
    operator?: string;
    observed?: unknown;
    manual?: boolean;
    grace_period_hours?: number | null;
    clause_revision?: string;
    environment?: string | null;
  };
  evaluated_at: string;
}

export interface InboxRow {
  change: ChangeEvent;
  classification: ClassificationResult;
  evaluation: Evaluation | null;
  evaluations: Evaluation[];
  resource: ResourceObservation | null;
}

export interface InboxResponse {
  rows: InboxRow[];
  last_visit: string | null;
  filter: {
    environment?: string | null;
    severity?: string | null;
    subscription_id?: string | null;
  };
}

export interface SavedView {
  id: string;
  name: string;
  filter: {
    environment?: string | null;
    severity?: string | null;
    subscription_id?: string | null;
    tracked_resources_only: boolean;
  };
  group_by: string | null;
  sort_by: string | null;
  updated_at: string;
}

export interface SnTicket {
  sys_id: string;
  number: string;
  short_description: string;
  state: string;
  priority: string | null;
  assignment_group: string | null;
  service: string | null;
  configuration_item: string | null;
  planned_start: string | null;
  planned_end: string | null;
  actual_start: string | null;
  actual_end: string | null;
  opened_at: string | null;
  impact_start: string | null;
  link: string;
  implementation_outcome: string | null;
}

export interface QueuesResponse {
  refresh_instant?: string;
  timezone?: string;
  executed: SnTicket[];
  scheduled_today: SnTicket[];
  high_priority_incidents: SnTicket[];
  errors?: Record<string, string>;
  /** Mirrors the server QueueSnapshot: a ServiceNow page cap was hit, so lists may be incomplete. */
  truncated?: boolean;
  meta?: Array<{
    queue_name: string;
    last_success: string | null;
    stale: boolean;
    unavailable: boolean;
    error: string | null;
  }>;
}

export interface IncidentChangeMatch {
  change: SnTicket;
  reasons: string[];
  elapsed_to_incident: string | null;
  match_kind: string;
}

export interface ChangesBeforeResponse {
  anchor: string | null;
  anchor_source: string | null;
  timezone?: string;
  lookback_hours?: number;
  coverage?: string;
  error?: string;
  message?: string;
  completed: IncidentChangeMatch[];
  implementing_at_start: IncidentChangeMatch[];
}

export interface TicketRelationship {
  id: string;
  record_id: string;
  record_number: string | null;
  relationship_type: string;
  lookup_status: string;
  instance_url: string;
  owning_service: string | null;
}

export interface ResourceTimelineResponse {
  resource: ResourceObservation | null;
  changes: ChangeEvent[];
  evaluations: Evaluation[];
  tickets: TicketRelationship[];
  coverage: unknown[];
}

export interface ChatAskResponse {
  answer?: string;
  records_sent?: number;
  gaps?: string[];
  error?: string;
}
