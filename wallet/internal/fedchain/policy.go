package fedchain

import (
	"slices"
	"strings"
)

// federationEntityType is never excluded by allowed_entity_types (Section 6.2.3).
const federationEntityType = "federation_entity"

// standardOperators are the operators of Section 6.1.3.1 in their order of application.
var standardOperators = []string{"value", "add", "default", "one_of", "subset_of", "superset_of", "essential"}

func isStandardOperator(operator string) bool { return slices.Contains(standardOperators, operator) }

// EntityMetadata returns the metadata of entityType for the chain's subject (Section 6.1.4).
// The Immediate Superior's metadata overrides the subject's own, then the chain's policies apply; the chain is not modified.
func EntityMetadata(chain *TrustChain, entityType string) (map[string]any, error) {
	if chain == nil || len(chain.Statements) == 0 {
		return nil, failure(ErrMetadata, "trust chain has no subject statement")
	}
	subject, superiors := chain.Statements[0], chain.Statements[1:]
	raw, ok := subject.Metadata[entityType]
	if !ok {
		return nil, failure(ErrMetadata, "subject metadata is missing")
	}
	own, ok := raw.(map[string]any)
	if !ok {
		return nil, failure(ErrMetadata, "subject metadata scope must be an object")
	}
	if err := checkNoNull(own, "subject"); err != nil {
		return nil, err
	}
	combined := cloneObject(own)
	if len(superiors) > 0 && superiors[0].Metadata[entityType] != nil {
		overlay, ok := superiors[0].Metadata[entityType].(map[string]any)
		if !ok {
			return nil, failure(ErrMetadata, "immediate superior metadata scope must be an object")
		}
		if err := checkNoNull(overlay, "immediate superior"); err != nil {
			return nil, err
		}
		for parameter, value := range overlay {
			combined[parameter] = cloneJSON(value)
		}
	}
	if err := checkEntityTypeAllowed(chain, entityType); err != nil {
		return nil, err
	}
	var policies []map[string]any
	for i := len(superiors) - 1; i >= 0; i-- {
		if superiors[i].isSubordinate() && superiors[i].MetadataPolicy != nil {
			policies = append(policies, superiors[i].MetadataPolicy)
		}
	}
	resolved, err := mergePolicies(policies)
	if err != nil {
		return nil, err
	}
	return applyPolicy(combined, resolved, entityType)
}

func checkEntityTypeAllowed(chain *TrustChain, entityType string) error {
	if entityType == federationEntityType {
		return nil
	}
	for _, statement := range chain.Statements {
		raw, ok := statement.Constraints["allowed_entity_types"]
		if !statement.isSubordinate() || !ok {
			continue
		}
		allowed, ok := asNonEmptyStrings(raw)
		if !ok {
			return failure(ErrMetadata, "allowed_entity_types constraint must be a string array")
		}
		if !slices.Contains(allowed, entityType) {
			return failure(ErrMetadata, "metadata entity type is disallowed by constraints")
		}
	}
	return nil
}

func checkNoNull(metadata map[string]any, label string) error {
	for _, value := range metadata {
		if value == nil {
			return failure(ErrMetadata, "%s metadata parameters must not be null", label)
		}
	}
	return nil
}

// mergePolicies merges metadata_policy claims ordered from the Trust Anchor down (Section 6.1.4.1), dropping non-standard operators.
func mergePolicies(policies []map[string]any) (map[string]any, error) {
	resolved := map[string]any{}
	for _, policy := range policies {
		for entityType, rawScope := range policy {
			scope, ok := rawScope.(map[string]any)
			if !ok {
				return nil, failure(ErrPolicy, "metadata policy scope must be an object")
			}
			current, ok := resolved[entityType].(map[string]any)
			if !ok {
				current = map[string]any{}
			}
			for parameter, rawParameter := range scope {
				next, ok := rawParameter.(map[string]any)
				if !ok {
					return nil, failure(ErrPolicy, "metadata parameter policy must be an object")
				}
				next = scopeAsArrays(parameter, next)
				if err := validateCombination(next); err != nil {
					return nil, err
				}
				merged, ok := current[parameter].(map[string]any)
				if !ok {
					merged = map[string]any{}
				}
				for _, operator := range standardOperators {
					value, ok := next[operator]
					if !ok {
						continue
					}
					if existing, ok := merged[operator]; ok {
						var err error
						if value, err = mergeOperator(parameter, operator, existing, value); err != nil {
							return nil, err
						}
					}
					merged[operator] = cloneJSON(value)
				}
				if err := validateCombination(merged); err != nil {
					return nil, err
				}
				if len(merged) > 0 {
					current[parameter] = merged
				}
			}
			if len(current) > 0 {
				resolved[entityType] = current
			}
		}
	}
	return resolved, nil
}

// mergeOperator combines two values of one operator per Section 6.1.3.1; both have passed validateCombination.
func mergeOperator(parameter, operator string, left, right any) (any, error) {
	switch operator {
	case "value", "default":
		if !equalJSON(left, right) && !(parameter == "scope" && equalStrings(left, right)) {
			return nil, failure(ErrPolicy, "metadata %s policy values do not match", operator)
		}
		return left, nil
	case "essential":
		return left == true || right == true, nil
	case "one_of":
		l, okL := left.([]any)
		r, okR := right.([]any)
		if !okL || !okR {
			return nil, failure(ErrPolicy, "metadata one_of policy values must be arrays")
		}
		var both []any
		for _, item := range l {
			if slices.ContainsFunc(r, func(c any) bool { return equalJSON(item, c) }) {
				both = append(both, item)
			}
		}
		if len(both) == 0 {
			return nil, failure(ErrPolicy, "metadata one_of policy merge is empty")
		}
		return both, nil
	}
	l, _ := asStrings(left)
	r, _ := asStrings(right)
	if operator == "subset_of" {
		return toJSONArray(intersect(l, r)), nil
	}
	return toJSONArray(union(l, r)), nil // add, superset_of
}

// equalStrings reports whether left and right are string arrays holding the same set of strings.
func equalStrings(left, right any) bool {
	l, okL := asStrings(left)
	r, okR := asStrings(right)
	return okL && okR && containsAll(l, r) && containsAll(r, l)
}

// validateCombination applies the operator combination rules of Section 6.1.3.1 to one parameter policy.
func validateCombination(policy map[string]any) error {
	value, hasValue := policy["value"]
	def, hasDefault := policy["default"]
	essential, hasEssential := policy["essential"]
	oneOf, hasOneOf := policy["one_of"]
	if hasDefault && def == nil {
		return failure(ErrPolicy, "metadata default policy must not be null")
	}
	if _, ok := essential.(bool); hasEssential && !ok {
		return failure(ErrPolicy, "metadata essential policy must be boolean")
	}
	if items, ok := oneOf.([]any); hasOneOf && (!ok || len(items) == 0) {
		return failure(ErrPolicy, "metadata one_of policy must be a non-empty array")
	}
	for _, operator := range []string{"add", "subset_of", "superset_of"} {
		if raw, ok := policy[operator]; ok {
			if _, err := operatorStrings(raw, operator); err != nil {
				return err
			}
		}
	}
	if hasValue && value == nil && essential == true {
		return failure(ErrPolicy, "metadata value and essential policies are incompatible")
	}
	if hasValue && value == nil && hasDefault {
		return failure(ErrPolicy, "metadata value and default policies are incompatible")
	}
	if hasOneOf {
		for _, other := range []string{"add", "subset_of", "superset_of"} {
			if _, ok := policy[other]; ok {
				return failure(ErrPolicy, "metadata one_of policy cannot be combined with %s", other)
			}
		}
		if hasValue && !isOneOfAllowed(oneOf, value) {
			return failure(ErrPolicy, "metadata value policy is not allowed by one_of")
		}
	}
	for _, rule := range []struct {
		subset, superset, message string
	}{
		{"add", "value", "metadata value policy must include add values"},
		{"value", "subset_of", "metadata value policy does not satisfy subset_of"},
		{"superset_of", "value", "metadata value policy does not satisfy superset_of"},
		{"add", "subset_of", "metadata add policy does not satisfy subset_of"},
		{"superset_of", "subset_of", "metadata subset_of policy does not satisfy superset_of"},
	} {
		subValue, okSub := policy[rule.subset]
		superValue, okSuper := policy[rule.superset]
		if !okSub || !okSuper {
			continue
		}
		// value null holds no values: it satisfies subset_of and superset_of, but includes no add value.
		if hasValue && value == nil && (rule.subset == "value" || rule.superset == "value") {
			if added, _ := asStrings(subValue); rule.subset != "add" || len(added) == 0 {
				continue
			}
			return failure(ErrPolicy, "%s", rule.message)
		}
		subset, err := operatorStrings(subValue, rule.subset)
		if err != nil {
			return err
		}
		superset, err := operatorStrings(superValue, rule.superset)
		if err != nil {
			return err
		}
		if !containsAll(superset, subset) {
			return failure(ErrPolicy, "%s", rule.message)
		}
	}
	return nil
}

// applyPolicy applies the resolved policy of entityType to metadata (Section 6.1.4.2), leaving metadata untouched.
func applyPolicy(metadata, resolved map[string]any, entityType string) (map[string]any, error) {
	result := cloneObject(metadata)
	scope, ok := resolved[entityType].(map[string]any)
	if !ok {
		if _, present := resolved[entityType]; present {
			return nil, failure(ErrPolicy, "metadata policy scope must be an object")
		}
		return result, nil
	}
	for parameter, raw := range scope {
		policy, ok := raw.(map[string]any)
		if !ok {
			return nil, failure(ErrPolicy, "metadata parameter policy must be an object")
		}
		policy = scopeAsArrays(parameter, policy)
		if err := validateCombination(policy); err != nil {
			return nil, err
		}
		value, present := result[parameter]
		value, present, err := applyParameter(parameter, value, present, policy)
		if err != nil {
			return nil, err
		}
		if present {
			result[parameter] = value
		} else {
			delete(result, parameter)
		}
	}
	return result, nil
}

// scopeAsArrays splits string value and default of the scope parameter, which operators treat as a string array (Section 6.1.3.1.8).
func scopeAsArrays(parameter string, policy map[string]any) map[string]any {
	if parameter != "scope" {
		return policy
	}
	split := cloneObject(policy)
	for _, operator := range []string{"value", "default"} {
		if text, ok := split[operator].(string); ok {
			split[operator] = toJSONArray(strings.Fields(text))
		}
	}
	return split
}

// applyParameter runs one parameter policy, which has passed validateCombination, in operator order.
func applyParameter(parameter string, value any, present bool, policy map[string]any) (any, bool, error) {
	if text, ok := value.(string); ok && parameter == "scope" {
		value = toJSONArray(strings.Fields(text))
	}
	if v, ok := policy["value"]; ok {
		value, present = cloneJSON(v), v != nil
	}
	if add, ok := policy["add"]; ok {
		additions, _ := asStrings(add)
		var existing []string
		if present {
			var err error
			if existing, err = parameterStrings(value, parameter); err != nil {
				return nil, false, err
			}
		}
		value, present = toJSONArray(union(existing, additions)), true
	}
	if def, ok := policy["default"]; ok && !present {
		value, present = cloneJSON(def), true
	}
	if oneOf, ok := policy["one_of"]; ok && present && !isOneOfAllowed(oneOf, value) {
		return nil, false, failure(ErrPolicy, "metadata value is not allowed by one_of")
	}
	if subsetOf, ok := policy["subset_of"]; ok && present {
		values, err := parameterStrings(value, parameter)
		if err != nil {
			return nil, false, err
		}
		allowed, _ := asStrings(subsetOf)
		value = toJSONArray(intersect(values, allowed))
	}
	if supersetOf, ok := policy["superset_of"]; ok && present {
		values, err := parameterStrings(value, parameter)
		if err != nil {
			return nil, false, err
		}
		required, _ := asStrings(supersetOf)
		if !containsAll(values, required) {
			return nil, false, failure(ErrPolicy, "metadata value does not satisfy superset_of")
		}
	}
	if policy["essential"] == true && !present {
		return nil, false, failure(ErrPolicy, "metadata essential value is missing")
	}
	if values, ok := asStrings(value); ok && present && parameter == "scope" {
		value = strings.Join(values, " ")
	}
	return value, present, nil
}

func isOneOfAllowed(oneOf, value any) bool {
	allowed, ok := oneOf.([]any)
	return ok && slices.ContainsFunc(allowed, func(c any) bool { return equalJSON(value, c) })
}

// operatorStrings reads the string array of an operator; "value" is read as a parameter value.
func operatorStrings(value any, operator string) ([]string, error) {
	if operator == "value" {
		return parameterStrings(value, "value")
	}
	values, ok := asStrings(value)
	if !ok {
		return nil, failure(ErrPolicy, "metadata %s policy must be a string array", operator)
	}
	return values, nil
}

func parameterStrings(value any, parameter string) ([]string, error) {
	values, ok := asStrings(value)
	if !ok {
		return nil, failure(ErrPolicy, "metadata parameter %s must be a string array for this policy", parameter)
	}
	return values, nil
}

func union(left, right []string) []string {
	result := make([]string, 0, len(left)+len(right))
	for _, v := range append(slices.Clone(left), right...) {
		if !slices.Contains(result, v) {
			result = append(result, v)
		}
	}
	return result
}

func intersect(left, right []string) []string {
	result := make([]string, 0, len(left))
	for _, v := range left {
		if slices.Contains(right, v) {
			result = append(result, v)
		}
	}
	return result
}

func containsAll(superset, subset []string) bool {
	for _, v := range subset {
		if !slices.Contains(superset, v) {
			return false
		}
	}
	return true
}
