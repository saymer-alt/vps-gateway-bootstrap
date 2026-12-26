"""Endpoint generation tracking based on explicit operator-controlled tokens.

The passive Mihomo API exposes no endpoint identity (no server/port). A generation token
is an operator assertion, not an independently verified endpoint fingerprint. WEM cannot
detect an endpoint change if the operator does not update the token.
"""
from .config import SAFE_TOKEN_RE
from .models import GenerationError


def normalize_generation(token):
    if token is None:
        return None
    if not isinstance(token, str) or not SAFE_TOKEN_RE.match(token):
        raise GenerationError("CONFIG_VALUE", "generation token is invalid")
    return token


def prepare_generation(conn, instance_id, entry, run_start_ns):
    """Create/advance generation row; returns metadata and conservative boundary cutoff."""
    token = normalize_generation(entry.generation)
    source = "operator_config" if token else "unknown"
    row = conn.execute(
        "SELECT generation_uid, generation_id, generation_source, profile, transport, path_kind, boundary_cutoff_ns "
        "FROM proxy_generations WHERE instance_id=? AND proxy_name=? AND active=1",
        (instance_id, entry.name),
    ).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, "
            "profile, transport, path_kind, started_at_ns, boundary_cutoff_ns, active) VALUES (?,?,?,?,?,?,?,?,?,1)",
            (instance_id, entry.name, token, source, entry.profile, entry.transport, entry.path_kind,
             run_start_ns, None),
        )
        uid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        return {
            "generation_uid": uid,
            "generation_id": token,
            "generation_source": source,
            "generation_state": "KNOWN_OPERATOR_ASSERTED" if token else "GENERATION_UNKNOWN",
            "changed": False,
            "is_new": True,
            "ambiguous": False,
            "boundary_cutoff_ns": None,
        }
    uid = row[0]
    old_token, old_source, old_profile, old_transport, old_path, old_boundary = row[1], row[2], row[3], row[4], row[5], row[6]
    if (old_profile != entry.profile or old_transport != entry.transport or old_path != entry.path_kind):
        raise GenerationError("GENERATION_IMMUTABLE_FIELDS_CHANGED",
                              "profile/transport/path_kind cannot change under the same generation")
    if (old_token or None) == (token or None) and old_source == source:
        state = "KNOWN_OPERATOR_ASSERTED" if token else "GENERATION_UNKNOWN"
        if old_source == "unknown" and old_token is not None:
            state = "AMBIGUOUS_HISTORY"
        return {
            "generation_uid": uid,
            "generation_id": token,
            "generation_source": source,
            "generation_state": state,
            "changed": False,
            "is_new": False,
            "ambiguous": state == "AMBIGUOUS_HISTORY",
            "boundary_cutoff_ns": old_boundary,
        }
    # Reuse of a previously closed token is ambiguous and must not reuse the closed row.
    ambiguous = False
    if token is not None:
        prior = conn.execute(
            "SELECT 1 FROM proxy_generations WHERE instance_id=? AND proxy_name=? AND generation_id=? AND active=0 LIMIT 1",
            (instance_id, entry.name, token),
        ).fetchone()
        ambiguous = prior is not None
    effective_source = "unknown" if ambiguous else source
    conn.execute(
        "UPDATE proxy_generations SET ended_at_ns=?, active=0 WHERE generation_uid=?",
        (run_start_ns, uid),
    )
    conn.execute(
        "INSERT INTO proxy_generations (instance_id, proxy_name, generation_id, generation_source, "
        "profile, transport, path_kind, started_at_ns, boundary_cutoff_ns, active) VALUES (?,?,?,?,?,?,?,?,?,1)",
        (instance_id, entry.name, token, effective_source, entry.profile, entry.transport, entry.path_kind,
         run_start_ns, run_start_ns),
    )
    new_uid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    if ambiguous:
        state = "AMBIGUOUS_HISTORY"
    elif token:
        state = "KNOWN_OPERATOR_ASSERTED"
    else:
        state = "GENERATION_UNKNOWN"
    return {
        "generation_uid": new_uid,
        "generation_id": token,
        "generation_source": effective_source,
        "generation_state": state,
        "changed": True,
        "is_new": True,
        "ambiguous": ambiguous,
        "boundary_cutoff_ns": run_start_ns,
    }
