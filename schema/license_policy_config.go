// SPDX-License-Identifier: Apache-2.0
/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package schema

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/CycloneDX/sbom-utility/common"
	"github.com/CycloneDX/sbom-utility/resources"
	"github.com/CycloneDX/sbom-utility/utils"
	"github.com/jwangsadinata/go-multimap/slicemultimap"

)

const (
	POLICY_ALLOW        = "allow"
	POLICY_DENY         = "deny"
	POLICY_NEEDS_REVIEW = "needs-review"
	POLICY_UNDEFINED    = "UNDEFINED"
	POLICY_CONFLICT     = "CONFLICT"
)

const (
	NAME_NO_ASSERTION = "NOASSERTION"
)

const (
	NOTES_COMPOUND_LICENSE = "Compound license"
)

var VALID_USAGE_POLICIES = []string{POLICY_ALLOW, POLICY_DENY, POLICY_NEEDS_REVIEW}
var ALL_USAGE_POLICIES = []string{POLICY_ALLOW, POLICY_DENY, POLICY_NEEDS_REVIEW, POLICY_UNDEFINED, POLICY_CONFLICT}

type LicensePolicy struct {
	Id             string   `json:"id"`
	Reference      string   `json:"reference"`
	IsOsiApproved  bool     `json:"osi"`
	IsFsfLibre     bool     `json:"fsf"`
	IsDeprecated   bool     `json:"deprecated"`
	Family         string   `json:"family"`
	Name           string   `json:"name"`
	UsagePolicy    string   `json:"usagePolicy"`
	Aliases        []string `json:"aliases"`
	Children       []string `json:"children"`
	Notes          []string `json:"notes"`
	Urls           []string `json:"urls"`
	AnnotationRefs []string `json:"annotationRefs"`

	// Alternative field names for --where searches
	AltUsagePolicy    string `json:"usage-policy"`
	AltAnnotationRefs string `json:"annotations"`
	AltSPDXId         string `json:"spdx-id"`
}

type LicensePolicyConfig struct {
	PolicyList                  []LicensePolicy   `json:"policies"`
	Annotations                 map[string]string `json:"annotations"`
	defaultPolicyConfigFile     string
	policyConfigFile            string
	loadOnce                    sync.Once
	hashOnce                    sync.Once
	licenseFamilyNameMap        *slicemultimap.MultiMap
	licenseIdMap                *slicemultimap.MultiMap
	filteredFamilyNameMap       *slicemultimap.MultiMap
	expressionLikePoliciesList  *[]LicensePolicy
}

func NewLicensePolicyConfig(configFile string) *LicensePolicyConfig {
	temp := LicensePolicyConfig{
		defaultPolicyConfigFile: configFile,
		policyConfigFile:        configFile,
	}
	return &temp
}

func (config *LicensePolicyConfig) Reset() {
	config.policyConfigFile = config.defaultPolicyConfigFile
	config.PolicyList = nil
	config.Annotations = nil
	if config.licenseFamilyNameMap != nil {
		config.licenseFamilyNameMap.Clear()
	}
	if config.licenseIdMap != nil {
		config.licenseIdMap.Clear()
	}
	if config.filteredFamilyNameMap != nil {
		config.filteredFamilyNameMap.Clear()
	}
}

func (config *LicensePolicyConfig) GetFamilyNameMap() (hashmap *slicemultimap.MultiMap, err error) {
	if config.licenseFamilyNameMap == nil {
		err = config.hashLicensePolicies()
	}
	return config.licenseFamilyNameMap, err
}

func (config *LicensePolicyConfig) GetLicenseIdMap() (hashmap *slicemultimap.MultiMap, err error) {
	if config.licenseIdMap == nil {
		err = config.hashLicensePolicies()
	}
	return config.licenseIdMap, err
}

func (config *LicensePolicyConfig) GetExpressionLikePoliciesList() (list *[]LicensePolicy, err error) {
	if config.expressionLikePoliciesList == nil {
		err = config.hashLicensePolicies()
	}
	return config.expressionLikePoliciesList, err
}

func LicensePolicyNotesContainValue(licensePolicy LicensePolicy, value string) bool {
	for _, note := range licensePolicy.Notes {
		if strings.Contains(note, value) {
			return true
		}
	}
	return false
}

func (config *LicensePolicyConfig) GetFilteredFamilyNameMap(whereFilters []common.WhereFilter) (hashmap *slicemultimap.MultiMap, err error) {
	// NOTE: This call is necessary as this will cause all `licensePolicyConfig.PolicyList`
	// entries to have alternative field names to be mapped (e.g., `usagePolicy` -> `usage-policy`)
	config.filteredFamilyNameMap, err = config.GetFamilyNameMap()

	if err != nil {
		return
	}

	if len(whereFilters) > 0 {
		// Always use a new filtered hashmap for each filtered list request
		config.filteredFamilyNameMap = slicemultimap.New()
		err = config.filteredHashLicensePolicies(whereFilters)
	}
	return config.filteredFamilyNameMap, err
}

func (config *LicensePolicyConfig) LoadHashPolicyConfigurationFile(policyFile string, defaultPolicyFile string) (err error) {
	// Do not pass a default file, it should fail if custom policy cannot be loaded
	// Only load the policy config. once
	config.loadOnce.Do(func() {
		err = config.innerLoadLicensePolicies(policyFile, defaultPolicyFile)
		if err != nil {
			return
		}

		// Note: the HashLicensePolicies function creates new id and name hashmaps
		// therefore there is no need to clear them
		err = config.hashLicensePolicies()
	})

	return
}

func (config *LicensePolicyConfig) innerLoadLicensePolicies(policyFile string, defaultPolicyFile string) (err error) {
	getLogger().Enter(policyFile)
	defer getLogger().Exit()

	var buffer []byte

	// Always reset the config if a new policy file is loaded
	config.Reset()

	if policyFile != "" {
		// locate the license policy file
		config.policyConfigFile, err = utils.FindVerifyConfigFileAbsPath(getLogger(), policyFile)

		if err != nil {
			return fmt.Errorf("unable to find license policy file: `%s`", policyFile)
		}

		// attempt to read in contents of the policy config.
		getLogger().Infof("Loading license policy file: `%s`...", config.policyConfigFile)
		buffer, err = os.ReadFile(config.policyConfigFile)
		if err != nil {
			return fmt.Errorf("unable to `ReadFile`: `%s`", config.policyConfigFile)
		}
	} else {
		// Attempt to load the default config file from embedded file resources
		getLogger().Infof("Loading (embedded) default license policy file: `%s`...", defaultPolicyFile)
		buffer, err = resources.LoadConfigFile(defaultPolicyFile)
		if err != nil {
			return fmt.Errorf("unable to read schema config file: `%s` from embedded resources: `%s`",
				defaultPolicyFile, resources.RESOURCES_CONFIG_DIR)
		}
	}

	// NOTE: this cleverly unmarshals into the current config instance this function is associated with
	errUnmarshal := json.Unmarshal(buffer, config)
	if errUnmarshal != nil {
		err = fmt.Errorf("cannot `Unmarshal`: `%s`", config.policyConfigFile)
		return
	}

	return
}

func (config *LicensePolicyConfig) hashLicensePolicies() (hashError error) {
	getLogger().Enter()
	defer getLogger().Exit()

	config.hashOnce.Do(func() {
		hashError = config.innerHashLicensePolicies()
	})
	return
}

func (config *LicensePolicyConfig) innerHashLicensePolicies() (err error) {
	getLogger().Enter()
	defer getLogger().Exit()

	// Note: we only need test to see if one of the maps has not been allocated
	// and populated to infer neither has
	config.licenseFamilyNameMap = slicemultimap.New()
	config.licenseIdMap = slicemultimap.New()
	config.expressionLikePoliciesList = &[]LicensePolicy{}

	for i, policy := range config.PolicyList {

		// Map old JSON key names to new key names (as they appear as titles in report columns)

		// Update the original entries in the []PolicyList stored in the global LicenseComplianceConfig
		getLogger().Debugf("Mapping: `Id`: `%s` to `spdx-id`: `%s`\n", policy.Id, policy.AltSPDXId)
		config.PolicyList[i].AltSPDXId = policy.Id
		getLogger().Debugf("Mapping: `UsagePolicy`: `%s` to `usage-policy`: `%s`\n", policy.Id, policy.AltSPDXId)
		config.PolicyList[i].AltUsagePolicy = policy.UsagePolicy
		getLogger().Debugf("Mapping: `AnnotationRefs`: `%s` to `annotations`: `%s`\n", policy.Id, policy.AltSPDXId)
		config.PolicyList[i].AltAnnotationRefs = strings.Join(policy.AnnotationRefs, ",")

		// Actually hash the policy
		err = config.hashPolicy(config.PolicyList[i])
		if err != nil {
			err = fmt.Errorf("unable to hash policy: %v", config.PolicyList[i])
			return
		}
	}
	return
}

// We will take the raw license policy and make it accessible for fast hash lookup
// Multiple hash maps are created understanding that license data in SBOMs can be
// based upon SPDX IDs <or> license names <or> license family names
// NOTE: we allow for both discrete policies based upon SPDX ID as well as
// "family" based policies.  This means given hash (lookup) might map to one or more
// family policies as well as a discrete one for specific SPDX ID.  In such cases,
// the policy MUST align (i.e., must not have both "allow" and "deny". Therefore,
// when we hash we assure that such a conflict does NOT exist at time of creation.
func (config *LicensePolicyConfig) hashPolicy(policy LicensePolicy) (err error) {
	// ONLY hash valid policy records.
	if !IsValidPolicyEntry(policy) {
		// Do not add it to any hash table
		getLogger().Tracef("WARNING: invalid policy entry (id: `%s`, name: `%s`). Skipping...", policy.Id, policy.Name)
		return
	}

	// Only add to "id" hashmap if "Id" value is valid
	// NOTE: do NOT hash entries with "" (empty) Id values; however, they may represent a "family" entry
	if policy.Id != "" {
		getLogger().Debugf("ID Hashmap: Adding policy Id=`%s`, Name=`%s`, Family=`%s`", policy.Id, policy.Name, policy.Family)
		config.licenseIdMap.Put(policy.Id, policy)

		// Record policies including conjuntions used in SPDX expressions in their names
		if IsExpressionLikePolicy(policy) {
			*config.expressionLikePoliciesList = append(*config.expressionLikePoliciesList, policy)
		}
	} else {
		getLogger().Debugf("WARNING: Skipping policy with no SPDX ID (empty)...")
	}

	// Assure we are not adding policy (value) to an existing hash
	// that represents a policy conflict.
	values, match := config.licenseFamilyNameMap.Get(policy.Family)

	// If a hashmap entry exists, see if current policy matches those
	// already added for that key
	if match {
		getLogger().Debugf("Family Hashmap: Entries exist for policy Id=`%s`, Name=`%s`, Family=`%s`", policy.Id, policy.Name, policy.Family)
		consistent := VerifyPoliciesMatch(policy, values)

		if !consistent {
			err = getLogger().Errorf("Multiple (possibly conflicting) policies declared for ID `%s`,family: `%s`, policy: `%s`",
				policy.Id,
				policy.Family,
				policy.UsagePolicy)
			return
		}
	}

	// NOTE: validation of policy struct (including "family" value) is done above
	getLogger().Debugf("Family Hashmap: Adding policy Id=`%s`, Name=`%s`, Family=`%s`", policy.Id, policy.Name, policy.Family)

	// Do NOT hash entries with and empty "Family" (name) value
	if policy.Family != "" {
		getLogger().Debugf("ID Hashmap: Adding policy Id=`%s`, Name=`%s`, Family=`%s`", policy.Id, policy.Name, policy.Family)
		config.licenseFamilyNameMap.Put(policy.Family, policy)
	} else {
		err = getLogger().Errorf("invalid policy: Family: \"\" (empty)")
		return
	}

	if len(policy.Children) > 0 {
		err = config.hashChildPolicies(policy)
		if err != nil {
			return
		}
	}

	return
}

func (config *LicensePolicyConfig) hashChildPolicies(policy LicensePolicy) (err error) {

	for _, childId := range policy.Children {
		// Copy of the parent policy and overwrite its "id" with the child's
		childPolicy := policy
		childPolicy.Id = childId
		// Do NOT copy children as this will break recursion
		childPolicy.Children = nil
		// No need to copy Notes and Urls which carry "family" information and links
		childPolicy.Notes = nil
		childPolicy.Urls = nil

		err = config.hashPolicy(childPolicy)
		if err != nil {
			return
		}
	}

	return
}

func (config *LicensePolicyConfig) filteredHashLicensePolicies(whereFilters []common.WhereFilter) (err error) {
	getLogger().Enter()
	defer getLogger().Exit(err)

	// NOTE: original []PolicyList includes values for both deprecated and current fields
	// So that filtered "queries" will work regardless (for backwards compatibility)
	for _, policy := range config.PolicyList {
		err = config.filteredHashLicensePolicy(policy, whereFilters)
		if err != nil {
			return
		}
	}
	return
}

// Hash a CDX Component and recursively those of any "nested" components
// TODO we should WARN if version is not a valid semver (e.g., examples/cyclonedx/BOM/laravel-7.12.0/bom.1.3.json)
func (config *LicensePolicyConfig) filteredHashLicensePolicy(policy LicensePolicy, whereFilters []common.WhereFilter) (err error) {
	var match bool = true
	var mapPolicy map[string]interface{}

	// See if the policy matches where filters criteria
	if len(whereFilters) > 0 {
		mapPolicy, err = utils.MarshalStructToJsonMap(policy)
		if err != nil {
			return
		}

		match, err = whereFilterMatch(mapPolicy, whereFilters)
		if err != nil {
			return
		}
	}

	// Hash policy if it matched where filters
	if match {
		getLogger().Debugf("Matched: Hashing Policy: id: %s, family: %s", policy.Id, policy.Family)
		config.filteredFamilyNameMap.Put(policy.Family, policy)
	}

	return
}

func (config *LicensePolicyConfig) FindPolicy(licenseInfo LicenseInfo) (matchedPolicy LicensePolicy, err error) {
	getLogger().Enter()
	defer getLogger().Exit()

	switch licenseInfo.LicenseChoiceTypeValue {
	case LC_TYPE_ID:
		// Regular case
		matchedPolicy, err = config.FindPolicyBySpdxId(licenseInfo.LicenseChoice.License.Id)
		if err != nil {
			return
		}
	
		// If no match found, try to find policy by URL in case there is any such
		if matchedPolicy.UsagePolicy == POLICY_UNDEFINED {
			matchedPolicy = config.FindPolicyByUrl(licenseInfo.LicenseChoice.License.Url)
		}
	case LC_TYPE_NAME:
		// Regular case, find policy by name within subset of policies that belong to the same license family
		matchedPolicy, err = config.FindPolicyByNameOrUrlInFamily(licenseInfo.LicenseChoice)
		if err != nil {
			return
		}

		// A family with conflicting usage policies is only a guess at the license,
		// so give the lookups below the chance to find the actual one, and report
		// the conflict only if none of them does
		familyConflict := matchedPolicy.UsagePolicy == POLICY_CONFLICT
		if familyConflict {
			matchedPolicy = LicensePolicy{UsagePolicy: POLICY_UNDEFINED}
		}

		// If no match found, try to find policy by name among all known policies
		if matchedPolicy.UsagePolicy == POLICY_UNDEFINED {
			matchedPolicy = config.FindPolicyByName(licenseInfo.LicenseChoice.License.Name)
		}

		// If still no match found, try to find policy by URL in case there is has any such
		if matchedPolicy.UsagePolicy == POLICY_UNDEFINED {
			matchedPolicy = config.FindPolicyByUrl(licenseInfo.LicenseChoice.License.Url)
		}

		// If still no match found, see if the license name or URL is actually a license expression
		if matchedPolicy.UsagePolicy == POLICY_UNDEFINED {
			if licenseInfo.LicenseChoice.License.Name != "" {
				matchedPolicy, err = config.ResolveLicenseExpression(licenseInfo.LicenseChoice.License.Name)
			} else if licenseInfo.LicenseChoice.License.Url != "" {
				matchedPolicy, err = config.ResolveLicenseExpression(licenseInfo.LicenseChoice.License.Url)
			}
		}

		if familyConflict && err == nil && matchedPolicy.UsagePolicy == POLICY_UNDEFINED {
			matchedPolicy.UsagePolicy = POLICY_CONFLICT
		}
	case LC_TYPE_EXPRESSION:
		// Regular case
		matchedPolicy, err = config.ResolveLicenseExpression(licenseInfo.LicenseChoice.Expression)
	default:
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
	}

	return
}

func (config *LicensePolicyConfig) FindPolicyBySpdxId(id string) (matchedPolicy LicensePolicy, err error) {
	getLogger().Enter("id:", id)
	defer getLogger().Exit()
	
	if !IsValidSpdxId(id) {
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
		return
	}

	// Note: this will cause all policy hashmaps to be initialized (created), if it has not bee
	licensePolicyIdMap, err := config.GetLicenseIdMap()
	if err != nil {
		err = getLogger().Errorf("license policy map error: `%w`", err)
		return
	}
	
	arrPolicies, matched := licensePolicyIdMap.Get(id)
	getLogger().Tracef("licensePolicyMapById.Get(%s): (%v) matches", id, len(arrPolicies))

	// There MUST be ONLY one policy per (discrete) license ID
	if len(arrPolicies) > 1 {
		err = getLogger().Errorf("Multiple (possibly conflicting) policies declared for SPDX ID=`%s`", id)
		return
	}

	if matched {
		// retrieve the usage policy from the single (first) entry
		matchedPolicy = arrPolicies[0].(LicensePolicy)
	} else {
		getLogger().Tracef("No policy match found for SPDX ID=`%s` ", id)
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
	}

	return
}

// NOTE: we will look for the "family" name encoded in the License.Name field
// and then search for a policy matching the license name or URL within that family
func (config *LicensePolicyConfig) FindPolicyByNameOrUrlInFamily(licenseChoice CDXLicenseChoice) (matchedPolicy LicensePolicy, err error) {
	licenseName := licenseChoice.License.Name
	licenseUrl := licenseChoice.License.Url
	getLogger().Enter("name, url:", licenseName, licenseUrl)
	defer getLogger().Exit()

	var matched bool
	var key string
	var arrPolicies []interface{}

	if licenseName == "" {
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
		return
	}

	// Note: this will cause all policy hashmaps to be initialized (created), if it has not been
	familyNameMap, _ := config.GetFamilyNameMap()

	// See if any of the policy family keys contain the family name
	matched, key, err = config.searchForLicenseFamilyName(licenseName)
	if err != nil {
		return
	}

	if matched {
		arrPolicies, _ = familyNameMap.Get(key)
		if len(arrPolicies) == 0 {
			err = getLogger().Errorf("No policy match found in hashmap for family name key: `%s`", key)
			return
		}
		var policies []LicensePolicy
		for _, policyItem := range arrPolicies {
			policy := policyItem.(LicensePolicy)
			policies = append(policies, policy)
		}

		matchedPolicy = config.FindPolicyByNameInPolicySubset(licenseName, policies)

		if matchedPolicy.UsagePolicy == POLICY_UNDEFINED {
			matchedPolicy = config.FindPolicyByUrlInPolicySubset(licenseUrl, policies)
		}

		// if matchedPolicy.UsagePolicy == POLICY_UNDEFINED {
			// NOTE: We can use the first policy (of a family) as fallback as they are
			// verified to be consistent when loaded from the policy config. file
			// !!!Important!!! No. Looking up the family name in the license name is
			// a weak strategy and may yield false positives. Defaulting to the first 
			// policy within the family at this point would lead to rather poor results 
			// in terms of accuracy and take away the chance to get better results based 
			// on other search strategies (e.g., global search of matching policy based 
			// on license URL)
			// matchedPolicy = arrPolicies[0].(LicensePolicy)
		// }

		// If no license in the family matches the name or URL, and the family has
		// more than one license, check if their "usage policies" conflict, to
		// display in the report. A license matched by name or URL has a policy of
		// its own, and the policies of the other licenses in its family don't
		// make it ambiguous.
		if matchedPolicy.UsagePolicy == POLICY_UNDEFINED && len(arrPolicies) > 1 {
			conflict := policyConflictExists(arrPolicies)
			if conflict {
				getLogger().Tracef("Usage policy conflict for license family name=`%s` ", licenseName)
				matchedPolicy.UsagePolicy = POLICY_CONFLICT
			}
		}
	} else {
		getLogger().Tracef("No policy match found for license family name=`%s` ", licenseName)
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
	}

	return
}

// Loop through all known license family names (in hashMap) to see if any
// appear in the CDX License "Name" field
func (config *LicensePolicyConfig) searchForLicenseFamilyName(licenseName string) (found bool, familyName string, err error) {
	getLogger().Enter()
	defer getLogger().Exit()

	if familyName = lookupFamilyNameForSpecialLicenseNameSynonyms(licenseName); familyName != "" {
		found = true
		getLogger().Debugf("Match found: License with special name synonym: '%s' belongs to license family: %s", licenseName, familyName)
		return
	}

	familyNameMap, err := config.GetFamilyNameMap()
	if err != nil {
		getLogger().Error(err)
		return
	}

	for _, familyName = range sortedFamilyNamesMostSpecificFirst(familyNameMap) {
		getLogger().Debugf("Searching for familyName: '%s' in License Name: %s", familyName, licenseName)
		found = containsFamilyName(licenseName, familyName)

		if found {
			getLogger().Debugf("Match found: familyName: '%s' in License Name: %s", familyName, licenseName)
			return
		}
	}

	return
}

// Returns the distinct family names of the given hashmap, longest (i.e., most specific) first and
// alphabetically among names of equal length. A license name can contain several family names
// (e.g., "BSD 4.3 RENO License" contains both "BSD" and "BSD-4.3"); searching them in this fixed
// order makes the most specific family win instead of whichever the map's random order yields first.
func sortedFamilyNamesMostSpecificFirst(familyNameMap *slicemultimap.MultiMap) (familyNames []string) {
	seen := make(map[string]bool)
	for _, key := range familyNameMap.Keys() {
		familyName := key.(string)
		if !seen[familyName] {
			seen[familyName] = true
			familyNames = append(familyNames, familyName)
		}
	}
	sort.Slice(familyNames, func(i, j int) bool {
		if len(familyNames[i]) != len(familyNames[j]) {
			return len(familyNames[i]) > len(familyNames[j])
		}
		return familyNames[i] < familyNames[j]
	})
	return
}

func (config *LicensePolicyConfig) FindPolicyByName(licenseName string) (matchedPolicy LicensePolicy) {
	return config.FindPolicyByNameInPolicySubset(licenseName, config.PolicyList)
}

func (config *LicensePolicyConfig) FindPolicyByNameInPolicySubset(licenseName string, licensePolicies []LicensePolicy) (matchedPolicy LicensePolicy) {
	getLogger().Enter("name:", licenseName)
	defer getLogger().Exit()

	if licenseName == "" {
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
		return
	}

	func() {
		for _, policy := range licensePolicies {
			if policy.Name == licenseName {
				matchedPolicy = policy
				return
			} else {
				for _, alias := range policy.Aliases {
					if alias == licenseName {
						matchedPolicy = policy
						return
					}
				}
			}
		}
		getLogger().Tracef("No policy match found for license name=`%s` ", licenseName)
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
	}()
	return
}

func (config *LicensePolicyConfig) FindPolicyByUrl(licenseUrl string) (matchedPolicy LicensePolicy) {
	return config.FindPolicyByUrlInPolicySubset(licenseUrl, config.PolicyList)
}

func (config *LicensePolicyConfig) FindPolicyByUrlInPolicySubset(licenseUrl string, licensePolicies []LicensePolicy) (matchedPolicy LicensePolicy) {
	getLogger().Enter("url:", licenseUrl)
	defer getLogger().Exit()

	if licenseUrl == "" {
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
		return
	}

	func() {
		licenseUrl = strings.TrimSuffix(licenseUrl, "/")
		for _, policy := range licensePolicies {
			for _, policyUrl := range policy.Urls {
				if strings.TrimSuffix(policyUrl, "/") == licenseUrl {
					matchedPolicy = policy
					return
				}
			}
		}
		if IsUnsecureUrl(licenseUrl) {
			licenseUrl = ToSecureUrl(licenseUrl)
			for _, policy := range licensePolicies {
				for _, policyUrl := range policy.Urls {
					if strings.TrimSuffix(policyUrl, "/") == licenseUrl {
						matchedPolicy = policy
						return
					}
				}
			}
		}
		getLogger().Tracef("No policy match found for license URL=`%s` ", licenseUrl)
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
	}()
	return
}

func (config *LicensePolicyConfig) ResolveLicenseExpression(licenseExpression string) (matchedPolicy LicensePolicy, err error) {
	getLogger().Enter("expression:", licenseExpression)
	defer getLogger().Exit()

	if licenseExpression == "" {
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
		return
	}

	// Parse expression according to SPDX spec.
	var expressionTree *CompoundExpression
	expressionTree, err = ParseExpression(config, licenseExpression)
	if err != nil {
		return
	}
	getLogger().Debugf("Parsed expression:\n%v", expressionTree)

	// e.g., UNDEFINED OR UNDEFINED -> UNDEFINED
	if expressionTree.LeftUsagePolicy == POLICY_UNDEFINED && expressionTree.RightUsagePolicy == POLICY_UNDEFINED {
		matchedPolicy.UsagePolicy = POLICY_UNDEFINED
		return
	}

	matchedPolicy.Name = expressionTree.CompoundName
	matchedPolicy.Notes = append(matchedPolicy.Notes, NOTES_COMPOUND_LICENSE)
	matchedPolicy.Urls = expressionTree.Urls
	matchedPolicy.UsagePolicy = expressionTree.CompoundUsagePolicy
	return
}

//------------------------------------------------
// License Policy "helper" functions
//------------------------------------------------

func IsValidUsagePolicy(usagePolicy string) bool {
	for _, entry := range VALID_USAGE_POLICIES {
		if usagePolicy == entry {
			return true
		}
	}
	return false
}

// NOTE: policy.Id == "" we allow as "valid" as this indicates a potential "family" entry (i.e., group of SPDX IDs)
func IsValidPolicyEntry(policy LicensePolicy) bool {

	if policy.Id != "" && !IsValidSpdxId(policy.Id) {
		getLogger().Warningf("invalid SPDX ID: `%s` (Name=`%s`). Skipping...", policy.Id, policy.Name)
		return false
	}

	if strings.TrimSpace(policy.Name) == "" {
		getLogger().Warningf("invalid Name: `%s` (Id=`%s`).", policy.Name, policy.Id)
	}

	if !IsValidUsagePolicy(policy.UsagePolicy) {
		getLogger().Warningf("invalid Usage Policy: `%s` (Id=`%s`, Name=`%s`). Skipping...", policy.UsagePolicy, policy.Id, policy.Name)
		return false
	}

	if !IsValidFamilyKey(policy.Family) {
		getLogger().Warningf("invalid Family: `%s` (Id=`%s`, Name=`%s`). Skipping...", policy.Family, policy.Id, policy.Name)
		return false
	}

	if policy.Id == "" {
		if len(policy.Children) < 1 {
			getLogger().Debugf("Family (policy): `%s`. Has no children (SPDX IDs) listed.", policy.Family)
		}
		// Test to make sure "family" entries (i.e. policy.Id == "") have valid "children" (SPDX IDs)
		for _, childId := range policy.Children {
			if !IsValidSpdxId(childId) {
				getLogger().Warningf("invalid Id: `%s` for Family: `%s`. Skipping...", childId, policy.Family)
			}
		}
	}

	// TODO - make sure policies with valid "Id" do NOT have children as these are
	// intended to be discrete (non-family-grouped) entries
	return true
}

// given an array of policies verify their "usage" policy does not represent a conflict
// Note: Different usage policies within the same family are acceptable and expected
// (e.g., GPL-2.0-with-classpath-exception may have "allow" while GPL-2.0 has "deny")
func VerifyPoliciesMatch(testPolicy LicensePolicy, policies []interface{}) bool {

	var currentPolicy LicensePolicy
	testUsagePolicy := testPolicy.UsagePolicy

	for _, current := range policies {
		currentPolicy = current.(LicensePolicy)
		getLogger().Debugf("Usage Policy=%s", currentPolicy.UsagePolicy)

		if currentPolicy.UsagePolicy != testUsagePolicy {
			// Log as debug instead of warning since policy variations within families
			// are intentional (e.g., exceptions have different policies than base licenses)
			getLogger().Debugf("Policy (Id: %s, Family: %s, Policy: %s) differs from other policies (%s) in the same family.",
				currentPolicy.Id,
				currentPolicy.Family,
				currentPolicy.UsagePolicy,
				testUsagePolicy)
		}
	}

	return true
}

// NOTE: caller assumes resp. for checking for empty input array
func policyConflictExists(arrPolicies []interface{}) bool {
	var currentUsagePolicy string
	var policy LicensePolicy

	// Init. usage policy to first entry in array
	policy = arrPolicies[0].(LicensePolicy)
	currentUsagePolicy = policy.UsagePolicy

	// Check every subsequent usage policy in array to identify mismatch (i.e., a conflict)
	for i := 1; i < len(arrPolicies); i++ {
		policy = arrPolicies[i].(LicensePolicy)
		if policy.UsagePolicy != currentUsagePolicy {
			return true
		}
	}
	return false
}

func lookupFamilyNameForSpecialLicenseNameSynonyms(licenseName string) string {
	if strings.HasPrefix(licenseName, "ASF") {
		return "Apache"
	} else if strings.HasPrefix(licenseName, "CDDL+GPL") {
		return "CDDL"
	} else if licenseName == "Public Domain" {
		return "Unlicense"
	}
	return ""
}

// Looks for an SPDX family (name) somewhere in the CDX License object "Name" field
func containsFamilyName(licenseName string, familyName string) bool {
	// NOTE: we do not currently normalize as we assume family names
	// are proper substring of SPDX IDs which are mixed case and
	// should match exactly as encoded.

	// !!!Important!!! Only match whole words in CDX License object "Name" field,
	// otherwise familyName = `GPL` for (license) name = `AGPL` would result in a false
	// positive.
	// if strings.Contains(name, familyName) {
	//  return true
	// }
	for _, word := range strings.Fields(licenseName) {
		if word == familyName {
			return true
		}
	}

	// Check if license name contains family name with spaces instead of dashes
	// (e.g., 'Bouncy Castle' instead of 'Bouncy-Castle'), again as whole words only
	// (e.g., family name `Net` must not match license name `NetBSD`)
	relaxedFamilyName := strings.ReplaceAll(familyName, "-", " ")
	if containsWholeWords(licenseName, relaxedFamilyName) {
		return true
	}

	// Check if family name matches license name initials excluding license version
	// (e.g., Eclipse Public License 1.0 -> EPL, Eclipse Public License - v 2.0 -> EPL, Eclipse Public License, Version 2.0 -> EPL)
	regex, err := getRegexForLicenseVersionSuffix()
	if err != nil {
		getLogger().Error(fmt.Errorf("unable to invoke regex. %v", err))
		return false
	}
	strippedLicenseName := regex.ReplaceAllString(licenseName, "")
	strippedLicenseName = strings.TrimPrefix(strippedLicenseName, "The ")
	words := strings.Fields(strippedLicenseName)
	var initials string
	for _, word := range words {
		initials += string(word[0])
	}
	return familyName == initials
}

// Returns true if text contains words such that neither the character before nor the one after
// the occurrence is a letter or digit (e.g., `BSD 4.3` is contained in `BSD 4.3 RENO License`
// and in `(BSD 4.3)`, but not in `BSD 4.31`; `Net` is not contained in `NetBSD`).
func containsWholeWords(text string, words string) bool {
	if words == "" {
		return false
	}
	isWordRune := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	for offset := 0; offset <= len(text)-len(words); {
		index := strings.Index(text[offset:], words)
		if index < 0 {
			return false
		}
		start := offset + index
		end := start + len(words)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if (start == 0 || !isWordRune(before)) && (end == len(text) || !isWordRune(after)) {
			return true
		}
		_, size := utf8.DecodeRuneInString(text[start:])
		offset = start + size
	}
	return false
}

// "getter" for compiled regex expression
func getRegexForLicenseVersionSuffix() (regex *regexp.Regexp, err error) {
	if licenseVersionSuffixRegexp == nil {
		licenseVersionSuffixRegexp, err = regexp.Compile(REGEX_LICENSE_VERSION_SUFFIX)
	}
	regex = licenseVersionSuffixRegexp
	return
}

// Supported conjunctions and prepositions
const (
	AND                   string = "AND"
	OR                    string = "OR"
	WITH                  string = "WITH"
	CONJUNCTION_UNDEFINED string = ""
)

func IsUrlish(value string) bool {
	return strings.HasPrefix(value, "http")
}

func IsUnsecureUrl(url string) bool {
	return strings.HasPrefix(url, "http://")
}

func ToSecureUrl(url string) string {
	return strings.ReplaceAll(url, "http://", "https://")
}

func SplitUrls(value string) (urls []string, err error) {
	regex, e := GetRegexForListSeparator()
	if e != nil {
		getLogger().Error(fmt.Errorf("unable to invoke regex. %v", e))
		err = e
		return
	}

	encountered := make(map[string]bool)
	urls = []string{}
	for _, url := range regex.Split(value, -1) {
		if !encountered[url] {
			encountered[url] = true
			urls = append(urls, url)
		}
	}

	return
}

//------------------------------------------------
// CDX LicenseChoice "helper" functions
//------------------------------------------------

// "getter" for compiled regex expression
func getRegexForValidSpdxId() (regex *regexp.Regexp, err error) {
	if spdxIdRegexp == nil {
		spdxIdRegexp, err = regexp.Compile(REGEX_VALID_SPDX_ID)
	}
	regex = spdxIdRegexp
	return
}

func IsValidSpdxId(id string) bool {
	regex, err := getRegexForValidSpdxId()
	if err != nil {
		getLogger().Error(fmt.Errorf("unable to invoke regex. %v", err))
		return false
	}
	return regex.MatchString(id)
}

func IsValidFamilyKey(key string) bool {
	var BAD_KEYWORDS = []string{"CONFLICT", "UNKNOWN"}

	// For now, valid family keys are subsets of SPDX IDs
	// Therefore, pass result from that SPDX ID validation function
	valid := IsValidSpdxId(key)

	// Test for keywords that we have seen set that clearly are not valid family names
	// TODO: make keywords configurable
	for _, keyword := range BAD_KEYWORDS {
		if strings.Contains(strings.ToLower(key), strings.ToLower(keyword)) {
			return false
		}
	}

	return valid
}

// "getter" for compiled regex expression
func GetRegexForListSeparator() (regex *regexp.Regexp, err error) {
	if listSeparatorRegexp == nil {
		listSeparatorRegexp, err = regexp.Compile(REGEX_LIST_SEPARATOR)
	}
	regex = listSeparatorRegexp
	return
}

// "getter" for compiled regex expression
func getRegexForLicenseExpression() (regex *regexp.Regexp, err error) {
	if licenseExpressionRegexp == nil {
		licenseExpressionRegexp, err = regexp.Compile(REGEX_LICENSE_EXPRESSION)
	}
	regex = licenseExpressionRegexp
	return
}

func IsLicenseExpression(expression string) bool {
	regex, err := getRegexForLicenseExpression()
	if err != nil {
		getLogger().Error(fmt.Errorf("unable to invoke regex. %v", err))
		return false
	}
	return regex.MatchString(expression)
}

// "getter" for compiled regex expression
func getRegexForLicenseRefExpression() (regex *regexp.Regexp, err error) {
	if licenseRefExpressionRegexp == nil {
		licenseRefExpressionRegexp, err = regexp.Compile(REGEX_LICENSE_REF_EXPRESSION)
	}
	regex = licenseRefExpressionRegexp
	return
}

func IsLicenseRefExpression(expression string) bool {
	regex, err := getRegexForLicenseRefExpression()
	if err != nil {
		getLogger().Error(fmt.Errorf("unable to invoke regex. %v", err))
		return false
	}
	return regex.MatchString(expression)
}

func StripLicenseRefPrefix(expression string) string {
	regex, err := getRegexForLicenseRefExpression()
	if err != nil {
		getLogger().Error(fmt.Errorf("unable to invoke regex. %v", err))
		return expression
	}
	return regex.ReplaceAllString(expression, "")
}