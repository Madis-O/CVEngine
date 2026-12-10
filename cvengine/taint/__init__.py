#__init__.py  Python taint/dataflow analyzer, split by job
# Tracks untrusted sources through branches, loops, attributes, containers, unpacking, walrus, lambdas,
# helper calls, and sanitizers into security sinks with full source->sink traces.
# Layers (each only imports the ones above it): common, sources, consts, guards, flow, sinks, walk, summaries, engine.
# Everything other modules import lives here so `from cvengine.taint import X` keeps working.
from cvengine.taint.common import (
    SinkSummary,
    TaintFinding,
    _shell_flag_cmd_arg,
    collect_import_aliases,
    resolve_call_name,
    xxe_feature_toggle,
)
from cvengine.taint.consts import collect_local_const_vars, is_safe_const_expr
from cvengine.taint.sinks import STDLIB_XML_PARSE
from cvengine.taint.summaries import analyze_repo_call_sites
from cvengine.taint.engine import analyze_python_taint_source, analyze_python_taint_tree, audit_python_taint

__all__ = [
    "STDLIB_XML_PARSE", "SinkSummary", "TaintFinding", "_shell_flag_cmd_arg", "analyze_python_taint_source",
    "analyze_python_taint_tree", "analyze_repo_call_sites", "audit_python_taint", "collect_import_aliases",
    "collect_local_const_vars", "is_safe_const_expr", "resolve_call_name", "xxe_feature_toggle",
]
