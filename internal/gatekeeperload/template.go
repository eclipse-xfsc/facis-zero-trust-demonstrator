// Package gatekeeperload loads a Rego policy from the TSA policy service into OPA Gatekeeper: it reads
// the active policy from the TSA pod's bundle sidecar (tsabundle.Source), gives it to Gatekeeper as a
// ConstraintTemplate and one constraint, and follows the TSA from revision to revision.
package gatekeeperload

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/tsabundle"
)

// Annotations of the template: which policy it is, and the signed bundle and revision it came from. They
// are there to be read by people: the loader reads none of them back.
const (
	PolicyAnnotation   = "ztd.facis.io/tsa-policy"
	BundleAnnotation   = "ztd.facis.io/tsa-bundle"
	RevisionAnnotation = "ztd.facis.io/tsa-revision"
)

// BlockedCode is the reason code of every refusal while no policy of the TSA is in force, and BlockedRevision
// what the template then names as its revision.
const (
	BlockedCode     = "ADM-NO-POLICY"
	BlockedRevision = "none"
)

type object = map[string]any

// policyName is how the template names a policy.
func policyName(c tsabundle.Coordinates) string { return c.Repository + "/" + c.Group + "/" + c.Name }

var word = regexp.MustCompile(`^[a-z][a-z0-9]*$`)

// Kind is the constraint kind of a policy: Tsa<Group><Name>. Its lower case names the template.
func Kind(c tsabundle.Coordinates) (string, error) {
	if !word.MatchString(c.Group) || !word.MatchString(c.Name) {
		return "", errors.New("a policy Gatekeeper loads needs a group and a name of lower-case letters and digits")
	}
	if strings.HasSuffix(c.Name, "candidate") {
		return "", errors.New("a policy's name must not end in candidate, which is the loader's")
	}
	return "Tsa" + strings.ToUpper(c.Group[:1]) + c.Group[1:] + strings.ToUpper(c.Name[:1]) + c.Name[1:], nil
}

// Template is the policy as a ConstraintTemplate.
func Template(s tsabundle.Source) (object, error) {
	kind, err := Kind(s.Coordinates)
	if err != nil {
		return nil, err
	}
	rego, err := Rego(s.Rego, s.Data)
	if err != nil {
		return nil, err
	}
	return template(s, kind, rego), nil
}

func template(s tsabundle.Source, kind, rego string) object {
	return object{
		"apiVersion": "templates.gatekeeper.sh/v1",
		"kind":       "ConstraintTemplate",
		"metadata": object{
			"name": strings.ToLower(kind),
			"annotations": object{
				"description":      "Loaded from the TSA policy service; change it by publishing a bundle (docs/tsa-policy.md).",
				PolicyAnnotation:   policyName(s.Coordinates),
				BundleAnnotation:   s.Bundle,
				RevisionAnnotation: s.Version,
			},
		},
		"spec": object{
			"crd":     object{"spec": object{"names": object{"kind": kind}}},
			"targets": []any{object{"target": "admission.k8s.gatekeeper.sh", "rego": rego}},
		},
	}
}

// Blocked is the policy's template while the loader knows of no policy of the TSA that Gatekeeper confirmed:
// under the policy's own kind, so the policy's constraint selects the same objects, it refuses every one of them.
// It is the loader's own Rego, with nothing of a bundle in it.
func Blocked(c tsabundle.Coordinates) (object, error) {
	kind, err := Kind(c)
	if err != nil {
		return nil, err
	}
	rego := "package tsablocked\n\nviolation[{\"msg\": msg}] {\n\tmsg := \"" + BlockedCode +
		": no verified policy of the TSA policy service is in force (policy " + c.Group + "/" + c.Name + ", revision " + BlockedRevision + ")\"\n}\n"
	return template(tsabundle.Source{Coordinates: c.At(BlockedRevision)}, kind, rego), nil
}

// Candidate is the same template under a kind of its own, <Kind>Candidate, which has no constraint: what
// Gatekeeper says of it is what it would say of the policy, and it decides nothing.
func Candidate(s tsabundle.Source) (object, error) {
	o, err := Template(s)
	if err != nil {
		return nil, err
	}
	kind, _ := Kind(s.Coordinates)
	kind += "Candidate"
	o["metadata"].(object)["name"] = strings.ToLower(kind)
	o["spec"].(object)["crd"] = object{"spec": object{"names": object{"kind": kind}}}
	return o, nil
}

// Rego is the bundle's policy with its data in it. Gatekeeper lets a template read no document of
// `data` but its own, so the bundle's data becomes a rule of the module, tsa_data, and every reference
// to data.bundle or data.config reads that rule instead. Nothing else of the policy changes; a policy
// that reads data in any other way is refused. Policy and data so change in Gatekeeper together.
func Rego(policy string, data json.RawMessage) (string, error) {
	if !json.Valid(data) || !strings.HasPrefix(strings.TrimSpace(string(data)), "{") {
		return "", errors.New("the policy's data is not a JSON object")
	}
	var out strings.Builder
	previous := "" // the identifier or character before this one, without spaces and comments
	for i := 0; i < len(policy); {
		j := i + 1
		switch c := policy[i]; {
		case c == '#':
			for j < len(policy) && policy[j] != '\n' {
				j++
			}
			out.WriteString(policy[i:j])
			i = j
			continue
		case c == '"' || c == '`':
			for j < len(policy) && policy[j] != c {
				if c == '"' && policy[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(policy) {
				return "", errors.New("the policy has a string that does not end")
			}
			j++
			previous = "string"
		case letter(c):
			for j < len(policy) && (letter(policy[j]) || (policy[j] >= '0' && policy[j] <= '9')) {
				j++
			}
			name := policy[i:j]
			if name == "tsa_data" {
				return "", errors.New("the policy uses the name tsa_data, which is the loader's")
			}
			if name == "data" && previous != "." {
				member := reference.FindStringSubmatch(policy[j:])
				if member == nil || previous == "import" || previous == "with" {
					return "", fmt.Errorf("the policy reads data other than as data.bundle and data.config (byte %d)", i)
				}
				out.WriteString("tsa_")
			}
			previous = name
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		default:
			previous = string(c)
		}
		out.WriteString(policy[i:j])
		i = j
	}
	return strings.TrimRight(out.String(), "\n") + "\n\n# The bundle's data.\ntsa_data := " + string(data) + "\n", nil
}

var reference = regexp.MustCompile(`^\.(bundle|config)\b`)

func letter(c byte) bool { return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z') }

// Constraint is the one constraint of the policy's kind; spec says what it selects and what it does.
func Constraint(c tsabundle.Coordinates, spec json.RawMessage) (object, error) {
	kind, err := Kind(c)
	if err != nil {
		return nil, err
	}
	return object{
		"apiVersion": "constraints.gatekeeper.sh/v1beta1",
		"kind":       kind,
		"metadata":   object{"name": "tsa-" + c.Group + "-" + c.Name},
		"spec":       spec,
	}, nil
}

// Blocking is the constraint while the loader blocks: the configured one with the action deny, whatever action it
// names, and without the actions per enforcement point that belong to the action scoped. The configured action
// says what a violation of the TSA's policy does; the block is no policy to try out, and refuses.
func Blocking(c tsabundle.Coordinates, spec json.RawMessage) (object, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(spec, &fields); err != nil || fields == nil {
		return nil, errors.New("the constraint's spec is not a JSON object")
	}
	if string(fields["enforcementAction"]) != `"deny"` {
		fields["enforcementAction"] = json.RawMessage(`"deny"`)
		delete(fields, "scopedEnforcementActions")
		denying, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		spec = denying
	}
	return Constraint(c, spec)
}
