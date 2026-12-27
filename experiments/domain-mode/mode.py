"""Experimental, conservative classifier; does not change policy or enforcement."""
from escheator import positive_grants


def scope_modes(policy, scope, global_enforcing):
    scope = tuple(scope)
    if type(global_enforcing) is not bool or not scope or len(set(scope)) != len(scope):
        raise ValueError("unknown global mode or invalid scope")
    wanted = set(scope)
    result = {}
    for typ in policy.types():
        name = str(typ)
        if name not in wanted:
            continue
        flag = typ.ispermissive
        # SETools Cython bindings may expose the permissive bit as int 0/1.
        # Accept only those exact representations, not arbitrary truthy values.
        if (type(flag) not in (bool, int) or flag not in (0, 1)
                or name in result):
            raise ValueError("unknown or duplicate domain mode")
        result[name] = "enforcing" if global_enforcing and not flag else "permissive"
    if result.keys() != wanted:
        raise ValueError("scope contains unknown concrete policy types")
    return result


def qualified_positive(event, modes):
    """Exclude permissive and unscoped sources, even for result=0 and denied=0."""
    return tuple(grant for grant in positive_grants(event)
                 if modes.get(grant.source_type) == "enforcing")
