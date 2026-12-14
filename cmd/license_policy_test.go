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

package cmd

import (
	"bufio"
	"bytes"
	"fmt"
	"testing"

	"github.com/CycloneDX/sbom-utility/common"
	"github.com/CycloneDX/sbom-utility/log"
	"github.com/CycloneDX/sbom-utility/schema"
	"github.com/CycloneDX/sbom-utility/utils"

)

const (
	// TODO: use the following file to test license expressions with "needs-review" usage policy value
	TEST_LICENSE_EXPRESSION_USAGE_POLICIES = "test/policy/license-policy-license-expression-test-data.json"
)

// Alternative license policy files for testing
const (
	POLICY_FILE_GOOD_BAD_MAYBE = "test/policy/license-policy-license-expression-test-data.json"
	// TODO: to confirm this conflict is caught as part of "license policy" command
	// TODO: to confirm this conflict is caught as part of "license list" command (with AND/OR as well)
	POLICY_FILE_FAMILY_NAME_USAGE_CONFLICT = "test/policy/license-policy-family-name-usage-conflict.json"
)

// Corresponding license IDs for testing (i.e., within POLICY_FILE_GOOD_BAD_MAYBE)
const (
	LICENSE_ID_GOOD  = "Good"
	LICENSE_ID_BAD   = "Bad"
	LICENSE_ID_MAYBE = "Maybe"
)

// -------------------------------------------
// license test helper functions
// -------------------------------------------

func NewLicensePolicyTestInfoBasic(format string, listLineWrap bool) *LicenseTestInfo {
	lti := NewLicenseTestInfo("", format, TI_LIST_SUMMARY_FALSE)
	lti.ListLineWrap = listLineWrap
	return lti
}

func LoadCustomPolicyFile(policyFile string) (customPolicyConfig *schema.LicensePolicyConfig, err error) {
	// Do not pass a default file, it should fail if custom policy cannot be loaded
	if policyFile != "" {
		customPolicyConfig = new(schema.LicensePolicyConfig)
		err = customPolicyConfig.LoadHashPolicyConfigurationFile(policyFile, "")
		if err != nil {
			getLogger().Warningf("unable to load policy configuration file: %v", err.Error())
			return
		}
	}
	return
}

func innerTestLicensePolicyListCustomAndBuffered(_ *testing.T, testInfo *LicenseTestInfo, whereFilters []common.WhereFilter) (outputBuffer bytes.Buffer, err error) {
	// Declare an output outputBuffer/outputWriter to use used during tests
	var outputWriter = bufio.NewWriter(&outputBuffer)
	// ensure all data is written to buffer before further validation
	defer outputWriter.Flush()

	// Use the test data to set the BOM input file and output format
	utils.GlobalFlags.ConfigLicensePolicyFile = testInfo.PolicyFile
	utils.GlobalFlags.PersistentFlags.InputFile = testInfo.InputFile
	utils.GlobalFlags.PersistentFlags.OutputFormat = testInfo.OutputFormat
	utils.GlobalFlags.LicenseFlags.Summary = testInfo.ListSummary

	// TODO: pass GlobalConfig to every Command to allow per-instance changes for tests
	// !!! IMPORTANT MUST explicitly set the global value for every single test
	utils.GlobalFlags.LicenseFlags.ListLineWrap = testInfo.ListLineWrap

	// set license policy config. per-test
	var policyConfig *schema.LicensePolicyConfig = LicensePolicyConfig
	if testInfo.PolicyFile != "" && testInfo.PolicyFile != DEFAULT_LICENSE_POLICY_CONFIG {
		policyConfig = new(schema.LicensePolicyConfig)
		err = policyConfig.LoadHashPolicyConfigurationFile(testInfo.PolicyFile, "")
		if err != nil {
			getLogger().Warningf("unable to load policy configuration file: %v", err.Error())
			return
		}
	}

	// Invoke the actual List command (API)
	err = ListLicensePolicies(outputWriter, policyConfig,
		utils.GlobalFlags.PersistentFlags, utils.GlobalFlags.LicenseFlags,
		whereFilters)

	return
}

func innerTestLicensePolicyList(t *testing.T, testInfo *LicenseTestInfo) (outputBuffer bytes.Buffer, err error) {

	// Parse out --where filters and exit out if error detected
	whereFilters, err := prepareWhereFilters(t, &testInfo.CommonTestInfo)
	if err != nil {
		return
	}

	// Perform the test with buffered output
	outputBuffer, err = innerTestLicensePolicyListCustomAndBuffered(t, testInfo, whereFilters)

	// Run all common tests against "result" values in the CommonTestInfo struct
	err = innerRunReportResultTests(t, &testInfo.CommonTestInfo, outputBuffer, err)

	return
}

//------------------------------------------------------
// Policy Expression: test 3-state logic combinations
// NOTE: uses a custom policy file with min. number
//       of entries to represent the 3 supported states
//------------------------------------------------------

// The policy config. has 3 states: { "allow", "deny", "needs-review" }; n=3
// which are always paired with a conjunctions; r=2
// and for evaluation, we do not care about order.  This means we have to
// account for 6 combinations with unique results (policy determinations)
// 1. schema.POLICY_DENY AND schema.POLICY_ALLOW
// 2. schema.POLICY_DENY AND schema.POLICY_NEEDS_REVIEW
// 3. schema.POLICY_DENY AND schema.POLICY_DENY
// 4. schema.POLICY_NEEDS_REVIEW AND schema.POLICY_ALLOW
// 5. schema.POLICY_NEEDS_REVIEW AND schema.POLICY_NEEDS_REVIEW
// 6. schema.POLICY_ALLOW AND schema.POLICY_ALLOW
// The CLI only logs a warning when the policy file cannot be loaded, so a malformed entry
// (e.g., a string where an array is expected) would otherwise go unnoticed.
func TestLicensePolicyConfigFilesLoadWithoutError(t *testing.T) {
	// the repository's license.json (as passed via --config-license)
	if err := new(schema.LicensePolicyConfig).LoadHashPolicyConfigurationFile(DEFAULT_LICENSE_POLICY_CONFIG, ""); err != nil {
		t.Errorf("%s: %v", DEFAULT_LICENSE_POLICY_CONFIG, err)
	}
	// the embedded default (resources/config/license.json)
	if err := new(schema.LicensePolicyConfig).LoadHashPolicyConfigurationFile("", DEFAULT_LICENSE_POLICY_CONFIG); err != nil {
		t.Errorf("embedded %s: %v", DEFAULT_LICENSE_POLICY_CONFIG, err)
	}
}

func TestLicensePolicyUsageConjunctionsANDCombinations(t *testing.T) {
	// Set the policy file to the reduced, 3-entry policy file used to test the 3 policy states
	testPolicyConfig, err := LoadCustomPolicyFile(POLICY_FILE_GOOD_BAD_MAYBE)
	if err != nil {
		t.Errorf("%s", err.Error())
	}

	// 1. schema.POLICY_DENY AND schema.POLICY_ALLOW
	EXP := "Bad AND Good"
	EXPECTED_USAGE_POLICY := schema.POLICY_DENY
	parsedExpression, err := schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy := parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 2. schema.POLICY_DENY AND schema.POLICY_NEEDS_REVIEW
	EXP = "Bad AND Maybe"
	EXPECTED_USAGE_POLICY = schema.POLICY_DENY
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 3. schema.POLICY_DENY AND schema.POLICY_DENY
	EXP = "Bad AND Bad"
	EXPECTED_USAGE_POLICY = schema.POLICY_DENY
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 4. schema.POLICY_NEEDS_REVIEW AND schema.POLICY_ALLOW
	EXP = "Maybe AND Good"
	EXPECTED_USAGE_POLICY = schema.POLICY_NEEDS_REVIEW
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 5. schema.POLICY_NEEDS_REVIEW AND schema.POLICY_NEEDS_REVIEW
	EXP = "Maybe AND Maybe"
	EXPECTED_USAGE_POLICY = schema.POLICY_NEEDS_REVIEW
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 6. schema.POLICY_ALLOW AND schema.POLICY_ALLOW
	EXP = "Good AND Good"
	EXPECTED_USAGE_POLICY = schema.POLICY_ALLOW
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}
}

// The policy config. has 3 states: { "allow", "deny", "needs-review" }; n=3
// which are always paired with a conjunctions; r=2
// and for evaluation, we do not care about order.  This means we have to
// account for 6 combinations with unique results (policy determinations)
// 1. schema.POLICY_ALLOW OR schema.POLICY_DENY
// 2. schema.POLICY_ALLOW OR schema.POLICY_NEEDS_REVIEW
// 3. schema.POLICY_ALLOW OR schema.POLICY_ALLOW
// 4. schema.POLICY_NEEDS_REVIEW OR schema.POLICY_DENY
// 5. schema.POLICY_NEEDS_REVIEW OR schema.POLICY_NEEDS_REVIEW
// 6. schema.POLICY_DENY OR schema.POLICY_DENY
func TestLicensePolicyUsageConjunctionsORCombinations(t *testing.T) {
	// Set the policy file to the reduced, 3-entry policy file used to test the 3 policy states
	testPolicyConfig, err := LoadCustomPolicyFile(POLICY_FILE_GOOD_BAD_MAYBE)
	if err != nil {
		t.Errorf("%s", err.Error())
	}

	// 1. schema.POLICY_ALLOW OR schema.POLICY_DENY
	EXP := "Good OR Bad"
	EXPECTED_USAGE_POLICY := schema.POLICY_ALLOW
	parsedExpression, err := schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy := parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 2. schema.POLICY_ALLOW OR schema.POLICY_NEEDS_REVIEW
	EXP = "Good OR Maybe"
	EXPECTED_USAGE_POLICY = schema.POLICY_ALLOW
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 3. schema.POLICY_ALLOW OR schema.POLICY_ALLOW
	EXP = "Good OR Good"
	EXPECTED_USAGE_POLICY = schema.POLICY_ALLOW
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 4. schema.POLICY_NEEDS_REVIEW OR schema.POLICY_DENY
	EXP = "Maybe OR Bad"
	EXPECTED_USAGE_POLICY = schema.POLICY_NEEDS_REVIEW
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 5. schema.POLICY_NEEDS_REVIEW OR schema.POLICY_NEEDS_REVIEW
	EXP = "Maybe OR Maybe"
	EXPECTED_USAGE_POLICY = schema.POLICY_NEEDS_REVIEW
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}

	// 6. schema.POLICY_DENY OR schema.POLICY_DENY
	EXP = "Bad OR Bad"
	EXPECTED_USAGE_POLICY = schema.POLICY_DENY
	parsedExpression, err = schema.ParseExpression(testPolicyConfig, EXP)
	if err != nil {
		t.Errorf("%s", err.Error())
	}
	resolvedPolicy = parsedExpression.CompoundUsagePolicy
	if resolvedPolicy != EXPECTED_USAGE_POLICY {
		t.Errorf("schema.ParseExpression(): \"%s\" returned: `%s`; expected: `%s`", EXP, resolvedPolicy, EXPECTED_USAGE_POLICY)
	}
}

//--------------------------------------------------------------
// Custom policy file tests (i.e., loads non-default policy files)
//--------------------------------------------------------------

// Use test file "test/policy/license-policy-family-name-usage-conflict.json"
// TODO: to confirm this conflict is caught at hash time (not load time)
func TestLicensePolicyFamilyUsagePolicyConflict(t *testing.T) {
	// Load custom policy file that contains a license usage policy conflict
	_, err := LoadCustomPolicyFile(POLICY_FILE_FAMILY_NAME_USAGE_CONFLICT)

	// Note: the conflict is only encountered on the "hash"; load only loads what policies are defined in the config.
	if err != nil {
		t.Errorf("%s", err.Error())
	}
}

func TestLicensePolicyCustomListGoodBadMaybe(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, true)
	lti.PolicyFile = POLICY_FILE_GOOD_BAD_MAYBE

	outputBuffer, err := innerTestLicensePolicyList(t, lti)

	if err != nil {
		t.Errorf("%s", err.Error())
		return
	}

	// test for sep. row
	TEST_LINE_NUM := 1
	TEST_VALUES := []string{REPORT_LIST_TITLE_ROW_SEPARATOR}
	matchFoundLine, matchFound := bufferLineContainsValues(outputBuffer, TEST_LINE_NUM, TEST_VALUES...)
	if !matchFound {
		t.Errorf("policy file does not contain expected values: `%v` at line: %v\n", TEST_VALUES, TEST_LINE_NUM)
		return
	} else {
		getLogger().Tracef("policy file contains expected values: `%v` at line: %v\n", TEST_VALUES, matchFoundLine)
	}

	// Assure "bad" policy has usage "deny"
	TEST_LINE_NUM = 2
	TEST_VALUES = []string{LICENSE_ID_BAD, schema.POLICY_DENY}
	matchFoundLine, matchFound = bufferLineContainsValues(outputBuffer, TEST_LINE_NUM, TEST_VALUES...)
	if !matchFound {
		t.Errorf("policy file does not contain expected values: `%v` at line: %v\n", TEST_VALUES, TEST_LINE_NUM)
		return
	} else {
		getLogger().Tracef("policy file contains expected values: `%v` at line: %v\n", TEST_VALUES, matchFoundLine)
	}

	// Assure "good" policy has usage "allow"
	TEST_LINE_NUM = 3
	TEST_VALUES = []string{LICENSE_ID_GOOD, schema.POLICY_ALLOW}
	matchFoundLine, matchFound = bufferLineContainsValues(outputBuffer, TEST_LINE_NUM, TEST_VALUES...)
	if !matchFound {
		t.Errorf("policy file does not contain expected values: `%v` at line: %v\n", TEST_VALUES, TEST_LINE_NUM)
		return
	} else {
		getLogger().Tracef("policy file contains expected values: `%v` at line: %v\n", TEST_VALUES, matchFoundLine)
	}

	// Assure "maybe" policy has usage "needs-review"
	TEST_LINE_NUM = 4
	TEST_VALUES = []string{LICENSE_ID_MAYBE, schema.POLICY_NEEDS_REVIEW}
	matchFoundLine, matchFound = bufferLineContainsValues(outputBuffer, TEST_LINE_NUM, TEST_VALUES...)
	if !matchFound {
		t.Errorf("policy file does not contain expected values: `%v` at line: %v\n", TEST_VALUES, TEST_LINE_NUM)
		return
	} else {
		getLogger().Tracef("policy file contains expected values: `%v` at line: %v\n", TEST_VALUES, matchFoundLine)
	}
}

//------------------------------------------------------
// Policy Find: by ID tests
// - NOTE: uses the default policy file (license.json)
//------------------------------------------------------

func TestLicensePolicyMatchByIdAllow(t *testing.T) {
	ID := "Apache-2.0"
	EXPECTED_POLICY := schema.POLICY_ALLOW

	policy, err := LicensePolicyConfig.FindPolicyBySpdxId(ID)
	if err != nil {
		t.Error(err)
	}

	if policy.UsagePolicy != EXPECTED_POLICY {
		t.Errorf("FindPolicyBySpdxId(): id: %s, returned: %v; expected: %v", ID, policy.UsagePolicy, EXPECTED_POLICY)
	} else {
		getLogger().Tracef("FindPolicyBySpdxId(): id: %s (%s), policy: %s\n", ID, policy.Name, policy.UsagePolicy)
	}
}

func TestLicensePolicyMatchByIdDeny(t *testing.T) {
	ID := "CC-BY-NC-1.0"
	EXPECTED_POLICY := schema.POLICY_DENY

	policy, err := LicensePolicyConfig.FindPolicyBySpdxId(ID)
	if err != nil {
		t.Error(err)
	}

	if policy.UsagePolicy != EXPECTED_POLICY {
		t.Errorf("FindPolicyBySpdxId(): id: %s, returned: %v; expected: %v", ID, policy.UsagePolicy, EXPECTED_POLICY)
	} else {
		getLogger().Tracef("FindPolicyBySpdxId(): id: %s (%s), policy: %s\n", ID, policy.Name, policy.UsagePolicy)
	}
}

func TestLicensePolicyMatchByIdFailureEmpty(t *testing.T) {
	ID := ""
	EXPECTED_POLICY := schema.POLICY_UNDEFINED

	policy, err := LicensePolicyConfig.FindPolicyBySpdxId(ID)
	if err != nil {
		t.Error(err)
	}

	if policy.UsagePolicy != EXPECTED_POLICY {
		t.Errorf("FindPolicyBySpdxId(): id: %s, returned: %v; expected: %v", ID, policy.UsagePolicy, EXPECTED_POLICY)
	} else {
		getLogger().Tracef("FindPolicyBySpdxId(): id: %s (%s), policy: %s\n", ID, policy.Name, policy.UsagePolicy)
	}
}

func TestLicensePolicyMatchByIdFailureFoo(t *testing.T) {
	ID := "Foo"
	EXPECTED_POLICY := schema.POLICY_UNDEFINED

	policy, err := LicensePolicyConfig.FindPolicyBySpdxId(ID)
	if err != nil {
		t.Error(err)
	}

	if policy.UsagePolicy != EXPECTED_POLICY {
		t.Errorf("FindPolicyBySpdxId(): id: %s, returned: %v; expected: %v", ID, policy.UsagePolicy, EXPECTED_POLICY)
	} else {
		getLogger().Tracef("FindPolicyBySpdxId(): id: %s (%s), policy: %s\n", ID, policy.Name, policy.UsagePolicy)
	}
}

//------------------------------------------------------
// Policy Find: by Family Name tests
// - NOTE: uses the default policy file (license.json)
//------------------------------------------------------

// A name that contains several family names ("BSD" and "BSD-4.3") must always resolve to the most
// specific family; the family names are kept in a map, so a single lookup could pass by chance.
func TestLicensePolicyMatchByFamilyNameMostSpecificFamilyWins(t *testing.T) {
	LICENSE_CHOICE := schema.CDXLicenseChoice{
		License: &schema.CDXLicense{
			Name: "BSD 4.3 RENO License",
		},
	}
	EXPECTED_ID := "BSD-4.3RENO"
	EXPECTED_POLICY := schema.POLICY_NEEDS_REVIEW

	for i := 0; i < 50; i++ {
		policy, err := LicensePolicyConfig.FindPolicyByNameOrUrlInFamily(LICENSE_CHOICE)
		if err != nil {
			t.Fatal(err)
		}
		if policy.Id != EXPECTED_ID || policy.UsagePolicy != EXPECTED_POLICY {
			t.Fatalf("FindPolicyByNameOrUrlInFamily(): name: %s, returned: %s (%s) in attempt %d; expected: %s (%s)",
				LICENSE_CHOICE.License.Name, policy.Id, policy.UsagePolicy, i+1, EXPECTED_ID, EXPECTED_POLICY)
		}
	}
}

// The GPL-2.0 family mixes allow, deny and needs-review licenses, but a license
// name or URL that matches one of them resolves to that license's own policy
func TestLicensePolicyMatchInConflictingFamilyResolvesToMatchedLicense(t *testing.T) {
	TESTS := []struct {
		name, url, expectedId, expectedPolicy string
	}{
		{"GNU General Public License, version 2 with the GNU Classpath Exception", "",
			"GPL-2.0-with-classpath-exception", schema.POLICY_ALLOW},
		{"Some GPL 2.0 License", "https://www.gnu.org/software/classpath/license.html",
			"GPL-2.0-with-classpath-exception", schema.POLICY_ALLOW},
		{"Some GPL 2.0 License", "https://opensource.org/licenses/MIT",
			"MIT", schema.POLICY_ALLOW},
	}
	for _, test := range TESTS {
		licenseInfo := schema.LicenseInfo{
			LicenseChoiceTypeValue: schema.LC_TYPE_NAME,
			LicenseChoice: schema.CDXLicenseChoice{
				License: &schema.CDXLicense{Name: test.name, Url: test.url},
			},
		}
		policy, err := LicensePolicyConfig.FindPolicy(licenseInfo)
		if err != nil {
			t.Fatal(err)
		}
		if policy.Id != test.expectedId || policy.UsagePolicy != test.expectedPolicy {
			t.Errorf("FindPolicy(): name: %s, url: %s, returned: %s (%s); expected: %s (%s)",
				test.name, test.url, policy.Id, policy.UsagePolicy, test.expectedId, test.expectedPolicy)
		}
	}
}

// A license name that only matches a family with conflicting usage policies
// remains a conflict
func TestLicensePolicyMatchInConflictingFamilyOnlyIsConflict(t *testing.T) {
	licenseInfo := schema.LicenseInfo{
		LicenseChoiceTypeValue: schema.LC_TYPE_NAME,
		LicenseChoice: schema.CDXLicenseChoice{
			License: &schema.CDXLicense{Name: "Some GPL 2.0 License"},
		},
	}
	policy, err := LicensePolicyConfig.FindPolicy(licenseInfo)
	if err != nil {
		t.Fatal(err)
	}
	if policy.UsagePolicy != schema.POLICY_CONFLICT {
		t.Errorf("FindPolicy(): name: %s, returned: %s (%s); expected: %s",
			licenseInfo.LicenseChoice.License.Name, policy.Id, policy.UsagePolicy, schema.POLICY_CONFLICT)
	}
}

func TestLicensePolicyMatchByFamilyNameBadExpression(t *testing.T) {
	// Assure OR appearance results in UNDEFINED
	LICENSE_CHOICE := schema.CDXLicenseChoice{
		License: &schema.CDXLicense{
			Name: "CC-BY-NC-1.0 OR Apache-2.0",
		},
	}
	EXPECTED_POLICY := schema.POLICY_UNDEFINED

	policy, err := LicensePolicyConfig.FindPolicyByNameOrUrlInFamily(LICENSE_CHOICE)
	if err != nil {
		t.Error(err)
	}
	getLogger().Tracef("policy: %v", policy)

	if policy.UsagePolicy != EXPECTED_POLICY {
		t.Errorf("FindPolicyByFamilyName(): contains expression: %s, returned: %v; expected: %v", LICENSE_CHOICE.License.Name, policy.UsagePolicy, EXPECTED_POLICY)
	} else {
		getLogger().Tracef("FindPolicyByFamilyName(): contains expression: %s, policy: %s\n", LICENSE_CHOICE.License.Name, policy.UsagePolicy)
	}

	// Assure AND appearance results in UNDEFINED
	LICENSE_CHOICE = schema.CDXLicenseChoice{
		License: &schema.CDXLicense{
			Name: "CC-BY-NC-1.0 AND Apache-2.0",
		},
	}
	policy, err = LicensePolicyConfig.FindPolicyByNameOrUrlInFamily(LICENSE_CHOICE)
	if err != nil {
		t.Error(err)
	}
	getLogger().Tracef("policy: %v", policy)

	if policy.UsagePolicy != EXPECTED_POLICY {
		t.Errorf("FindPolicyByFamilyName(): contains expression: %s, returned: %v; expected: %v", LICENSE_CHOICE.License.Name, policy.UsagePolicy, EXPECTED_POLICY)
	} else {
		getLogger().Tracef("FindPolicyByFamilyName(): contains expression: %s, policy: %s\n", LICENSE_CHOICE.License.Name, policy.UsagePolicy)
	}

	// Assure WITH appearance results in UNDEFINED
	LICENSE_CHOICE = schema.CDXLicenseChoice{
		License: &schema.CDXLicense{
			Name: "CC-BY-NC-1.0 WITH some-clause",
		},
	}
	policy, err = LicensePolicyConfig.FindPolicyByNameOrUrlInFamily(LICENSE_CHOICE)
	if err != nil {
		t.Error(err)
	}
	getLogger().Tracef("policy: %v", policy)

	if policy.UsagePolicy != EXPECTED_POLICY {
		t.Errorf("FindPolicyByFamilyName(): contains expression: %s, returned: %v; expected: %v", LICENSE_CHOICE.License.Name, policy.UsagePolicy, EXPECTED_POLICY)
	} else {
		getLogger().Tracef("FindPolicyByFamilyName(): contains expression: %s, policy: %s\n", LICENSE_CHOICE.License.Name, policy.UsagePolicy)
	}
}

//-----------------------------------------------------------------------------
// Test --wrap flag
// i.e., wraps policy (lines) where multiple URLs, Notes or Annotations are found
//-----------------------------------------------------------------------------

func TestLicensePolicyListWrapFalse(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.ResultExpectedLineCount = 289 // title and data rows
	// Verify first data row has expected values
	// sanity (spot) check row values
	lti.ResultLineContainsValuesAtLineNum = 2
	lti.ResultLineContainsValues = []string{"0BSD", schema.POLICY_ALLOW}
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

func TestLicensePolicyListWrapTrue(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, true)
	lti.ResultExpectedLineCount = 463 // title and data rows
	// sanity (spot) check row values
	lti.ResultLineContainsValuesAtLineNum = 2
	lti.ResultLineContainsValues = []string{"0BSD", schema.POLICY_ALLOW}
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

//--------------------------------------------------------------
//  --where tests (using custom good|bad|maybe policy file)
//--------------------------------------------------------------

// Test using custom policy file with just 3 entries: good|bad|maybe
func TestLicensePolicyCustomListWhereTestUsagePolicyAllow(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.PolicyFile = POLICY_FILE_GOOD_BAD_MAYBE
	lti.WhereClause = "usage-policy=allow"
	lti.ResultExpectedLineCount = 3
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

// Test using custom policy file with just 3 entries: good|bad|maybe
func TestLicensePolicyListCustomWhereTestUsagePolicyDeny(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.PolicyFile = POLICY_FILE_GOOD_BAD_MAYBE
	lti.WhereClause = "usage-policy=deny"
	lti.ResultExpectedLineCount = 3
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

// Test using custom policy file with just 3 entries: good|bad|maybe
func TestLicensePolicyListCustomWhereTestUsagePolicyNeedsReview(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.PolicyFile = POLICY_FILE_GOOD_BAD_MAYBE
	lti.WhereClause = "usage-policy=needs-review"
	lti.ResultExpectedLineCount = 3
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

// Test using custom policy file with just 3 entries: good|bad|maybe
func TestLicensePolicyListCustomCSVWhereTestUsagePolicyAllow(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_CSV, false)
	lti.PolicyFile = POLICY_FILE_GOOD_BAD_MAYBE
	lti.WhereClause = "usage-policy=allow"
	lti.ResultExpectedLineCount = 2
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

// Test using custom policy file with just 3 entries: good|bad|maybe
func TestLicensePolicyListCustomMarkdownWhereTestUsagePolicyAllow(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_MARKDOWN, false)
	lti.PolicyFile = POLICY_FILE_GOOD_BAD_MAYBE
	lti.WhereClause = "usage-policy=allow"
	lti.ResultExpectedLineCount = 3
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

//--------------------------------------------------------------
//  --where tests (using default policy file)
//--------------------------------------------------------------

func TestLicensePolicyListTextWhereId0BSD(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.WhereClause = "id=0B"
	lti.ResultLineContainsValuesAtLineNum = 3
	lti.ResultExpectedLineCount = 3
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

func TestLicensePolicyListWhereUsagePolicyDeny(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.WhereClause = "usage-policy=deny"
	lti.ResultExpectedLineCount = 17
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

func TestLicensePolicyListWhereAnnotationNeedsIPApproval(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.WhereClause = "annotations=NEEDS-IP"
	lti.ResultExpectedLineCount = 19
	// sanity (spot) check row values
	lti.ResultLineContainsValuesAtLineNum = 2
	lti.ResultLineContainsValues = []string{"BSD-2-Clause", schema.POLICY_NEEDS_REVIEW}
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		s, _ := log.FormatStruct(lti)
		fmt.Printf(">>> %s\n", s)
	}
}

func TestLicensePolicyListWhereAnnotation0BSDNeedsIPApproval(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.WhereClause = "annotations=NEEDS-IP,id=BSD-4"
	lti.ResultExpectedLineCount = 6
	// sanity (spot) check row values
	lti.ResultLineContainsValuesAtLineNum = 2
	lti.ResultLineContainsValues = []string{"BSD-4-Clause", schema.POLICY_NEEDS_REVIEW}
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		s, _ := log.FormatStruct(lti)
		fmt.Printf(">>> %s\n", s)
	}
}

func TestLicensePolicyListWhereFamilyApache(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.WhereClause = "family=Apache"
	lti.ResultExpectedLineCount = 6
	// sanity (spot) check row values
	lti.ResultLineContainsValuesAtLineNum = 2
	lti.ResultLineContainsValues = []string{"Apache License Version 1.0", schema.POLICY_ALLOW}
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

func TestLicensePolicyListWhereAliases(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.WhereClause = "aliases=Apache"
	lti.ResultExpectedLineCount = 3
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

func TestLicensePolicyListWhereDeprecatedTrue(t *testing.T) {
	lti := NewLicensePolicyTestInfoBasic(FORMAT_TEXT, false)
	lti.WhereClause = "deprecated=true"
	lti.ResultExpectedLineCount = 18 // 16 matches + 2 title rows
	_, err := innerTestLicensePolicyList(t, lti)
	if err != nil {
		t.Error(err)
	}
}

//------------------------------------------------
// Policy Expression: parser & usage policy tests
//------------------------------------------------

func TestLicensePolicyMatchByExpFailureInvalidRightExp(t *testing.T) {
	EXP := "(Apache-1.0 OR Apache-1.1) AND Foobar"
	EXPECTED_NAME := "( Apache License Version 1.0 OR Apache License Version 1.1 ) AND NOASSERTION"
	EXPECTED_POLICY := schema.POLICY_UNDEFINED
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyMatchByExpFailureInvalidLeftExp(t *testing.T) {
	EXP := "Foobar AND ( Apache-1.0 OR Apache-1.1 )"
	EXPECTED_NAME := "NOASSERTION AND ( Apache License Version 1.0 OR Apache License Version 1.1 )"
	EXPECTED_POLICY := schema.POLICY_UNDEFINED
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyExpressionNoConjunction(t *testing.T) {
	EXP := "Unicode-3.0"
	EXPECTED_POLICY := schema.POLICY_ALLOW
	EXPECTED_NAME := "Unicode License v3"
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyExpressionAndConjunction(t *testing.T) {
	EXP := "EPL-1.0 AND CDDL-1.0"
	EXPECTED_POLICY := schema.POLICY_NEEDS_REVIEW
	EXPECTED_NAME := "Eclipse Public License 1.0 AND Common Development and Distribution License 1.0"
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyExpressionOrConjunction(t *testing.T) {
	EXP := "BSD-3-Clause OR MIT"
	EXPECTED_NAME := "BSD 3-Clause \"New\" or \"Revised\" License OR MIT License"
	EXPECTED_POLICY := schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "LGPL-2.0-or-later OR MPL-1.1"
	EXPECTED_NAME = "GNU Library General Public License v2 or later OR Mozilla Public License 1.1"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "CDDL-1.0 OR MPL-1.1"
	EXPECTED_NAME = "Common Development and Distribution License 1.0 OR Mozilla Public License 1.1"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "Apache-2.0 OR LGPL-2.1-or-later"
	EXPECTED_NAME = "Apache License Version 2.0 OR GNU Lesser General Public License v2.1 or later"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyExpressionWithConjunction(t *testing.T) {
	EXP := "GPL-2.0 WITH Classpath-exception-2.0"
	EXPECTED_NAME := "GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY := schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0 WITH OpenJDK-assembly-exception-1.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH OpenJDK Assembly exception 1.0"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0 WITH Classpath-exception-2.0 WITH OpenJDK-assembly-exception-1.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 WITH OpenJDK Assembly exception 1.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0 WITH OpenJDK-assembly-exception-1.0 WITH Classpath-exception-2.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH OpenJDK Assembly exception 1.0 WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyExpressionWithKnownException(t *testing.T) {
	EXP := "Apache-2.0 WITH LLVM-exception"
	EXPECTED_NAME := "Apache License Version 2.0 WITH LLVM Exception"
	EXPECTED_POLICY := schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-3.0-or-later WITH GCC-exception-3.1"
	EXPECTED_NAME = "GNU General Public License v3.0 or later WITH GCC Runtime Library exception 3.1"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

// An exception's policy applies only to the license family it was assessed with (its own family);
// attached to a license of another family, the stricter of both policies applies
func TestLicensePolicyExpressionWithExceptionOfAnotherFamily(t *testing.T) {
	// LLVM-exception is assessed with Apache-2.0, not with GPL-3.0
	EXP := "GPL-3.0-only WITH LLVM-exception"
	EXPECTED_NAME := "GNU General Public License v3.0 only WITH LLVM Exception"
	EXPECTED_POLICY := schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// Classpath-exception-2.0 belongs to GPL-2.0, not to GPL-3.0
	EXP = "GPL-3.0-only WITH Classpath-exception-2.0"
	EXPECTED_NAME = "GNU General Public License v3.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// GCC-exception-3.1 belongs to GPL-3.0; with an allowed license of another family, its own
	// "needs-review" is the stricter policy
	EXP = "Apache-2.0 WITH GCC-exception-3.1"
	EXPECTED_NAME = "Apache License Version 2.0 WITH GCC Runtime Library exception 3.1"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// Exceptions of both families chained: they share no family, so the license's "deny" wins
	EXP = "GPL-2.0 WITH Classpath-exception-2.0 WITH LLVM-exception"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 WITH LLVM Exception"
	EXPECTED_POLICY = schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// Exceptions of the license's family keep their policy
	EXP = "GPL-2.0-or-later WITH Universal-FOSS-exception-1.0"
	EXPECTED_NAME = "GNU General Public License v2.0 or later WITH Universal FOSS Exception Version 1.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0-only WITH Linux-syscall-note"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Linux Syscall Note"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

// An exception without a policy must not inherit "allow" from the license it is attached to
func TestLicensePolicyExpressionWithUnknownException(t *testing.T) {
	// "allow" license: capped at "needs-review"
	EXP := "Apache-2.0 WITH Unknown-exception"
	EXPECTED_NAME := "Apache License Version 2.0 WITH NOASSERTION"
	EXPECTED_POLICY := schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// "needs-review" license: unchanged
	EXP = "BSD-2-Clause-Views WITH Unknown-exception"
	EXPECTED_NAME = "BSD 2-Clause with views sentence WITH NOASSERTION"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// "deny" license: unchanged
	EXP = "GPL-2.0-only WITH Unknown-exception"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH NOASSERTION"
	EXPECTED_POLICY = schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// unknown license: unchanged
	EXP = "Unknown-license WITH Unknown-exception"
	EXPECTED_NAME = "NOASSERTION WITH NOASSERTION"
	EXPECTED_POLICY = schema.POLICY_UNDEFINED
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// combined with other conjunctions
	EXP = "MIT AND Apache-2.0 WITH Unknown-exception"
	EXPECTED_NAME = "MIT License AND Apache License Version 2.0 WITH NOASSERTION"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "Apache-2.0 WITH Unknown-exception AND MIT"
	EXPECTED_NAME = "Apache License Version 2.0 WITH NOASSERTION AND MIT License"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "MIT OR Apache-2.0 WITH Unknown-exception"
	EXPECTED_NAME = "MIT License OR Apache License Version 2.0 WITH NOASSERTION"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

// An exception's policy must not turn a license without a policy into "allow"
func TestLicensePolicyExpressionWithUnknownLicense(t *testing.T) {
	// "allow" exception: capped at "needs-review"
	EXP := "Unknown-license WITH Classpath-exception-2.0"
	EXPECTED_NAME := "NOASSERTION WITH Classpath exception 2.0"
	EXPECTED_POLICY := schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// "needs-review" exception: unchanged
	EXP = "Unknown-license WITH OpenJDK-assembly-exception-1.0"
	EXPECTED_NAME = "NOASSERTION WITH OpenJDK Assembly exception 1.0"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// combined with other conjunctions
	EXP = "MIT AND Unknown-license WITH Classpath-exception-2.0"
	EXPECTED_NAME = "MIT License AND NOASSERTION WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyExpressionWithLikeConjunction(t *testing.T) {
	EXP := "GPL-2.0 with Classpath-exception-2.0"
	EXPECTED_NAME := "GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY := schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0 w/ Classpath-exception-2.0 w/OpenJDK-assembly-exception-1.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 WITH OpenJDK Assembly exception 1.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0 W/ Classpath-exception-2.0 W/OpenJDK-assembly-exception-1.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 WITH OpenJDK Assembly exception 1.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyExpressionNameTerms(t *testing.T) {
	EXP := "GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_NAME := "GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY := schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL2 WITH CPE"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GNU General Public License v2.0 or later OR The MIT License"
	EXPECTED_NAME = "GNU General Public License v2.0 or later OR MIT License"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "Eclipse Public License 2.0 OR GNU General Public License v2.0 w/Classpath exception"
	EXPECTED_NAME = "Eclipse Public License 2.0 OR GNU General Public License v2.0 w/Classpath exception"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "Eclipse Public License - v 2.0 OR GNU General Public License, version 2 with the GNU Classpath Exception"
	EXPECTED_NAME = "Eclipse Public License 2.0 OR GNU General Public License v2.0 w/Classpath exception"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

func TestLicensePolicyExpressionUrlTerms(t *testing.T) {
	EXP := "https://opensource.org/licenses/GPL-2.0 WITH https://fedoraproject.org/wiki/Licensing/GPL_Classpath_Exception"
	EXPECTED_NAME := "GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY := schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "https://www.gnu.org/licenses/old-licenses/gpl-2.0-standalone.html OR https://opensource.org/licenses/MIT"
	EXPECTED_NAME = "GNU General Public License v2.0 only OR MIT License"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "https://opensource.org/licenses/GPL-2.0 OR https://github.com/mockito/mockito/blob/main/LICENSE"
	EXPECTED_NAME = "GNU General Public License v2.0 only OR MIT License"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "https://www.eclipse.org/legal/epl-2.0 OR https://www.gnu.org/software/classpath/license.html"
	EXPECTED_NAME = "Eclipse Public License 2.0 OR GNU General Public License v2.0 w/Classpath exception"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "https://projects.eclipse.org/license/epl-2.0 OR https://projects.eclipse.org/license/secondary-gpl-2.0-cp"
	EXPECTED_NAME = "Eclipse Public License 2.0 OR GNU General Public License v2.0 w/Classpath exception"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}

// NOTE: we need more tests that verify support of multiple conjunctions without
// parenthetical groups
func TestLicensePolicyExpressionWithMultipleConjunctions(t *testing.T) {
	// a AND b AND c

	EXP := "BSD-3-Clause AND MIT AND EPL-2.0"
	EXPECTED_NAME := "BSD 3-Clause \"New\" or \"Revised\" License AND MIT License AND Eclipse Public License 2.0"
	EXPECTED_POLICY := schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "BSD-3-Clause AND MIT AND GPL-2.0"
	EXPECTED_NAME = "BSD 3-Clause \"New\" or \"Revised\" License AND MIT License AND GNU General Public License v2.0 only"
	EXPECTED_POLICY = schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "EPL-1.0 AND Apache-2.0 AND CDDL-1.0"
	EXPECTED_NAME = "Eclipse Public License 1.0 AND Apache License Version 2.0 AND Common Development and Distribution License 1.0"
	EXPECTED_POLICY = schema.POLICY_NEEDS_REVIEW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// a AND b OR c

	EXP = "BSD-3-Clause AND MIT OR GPL-2.0"
	EXPECTED_NAME = "BSD 3-Clause \"New\" or \"Revised\" License AND MIT License OR GNU General Public License v2.0 only"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "BSD-3-Clause AND CC-BY-NC-4.0 OR GPL-2.0"
	EXPECTED_NAME = "BSD 3-Clause \"New\" or \"Revised\" License AND Creative Commons Attribution Non Commercial 4.0 International OR GNU General Public License v2.0 only"
	EXPECTED_POLICY = schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// a AND b WITH c

	EXP = "BSD-3-Clause AND GPL-2.0 WITH Classpath-exception-2.0"
	EXPECTED_NAME = "BSD 3-Clause \"New\" or \"Revised\" License AND GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "CC-BY-NC-4.0 AND GPL-2.0 WITH Classpath-exception-2.0"
	EXPECTED_NAME = "Creative Commons Attribution Non Commercial 4.0 International AND GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// a OR b AND c

	EXP = "BSD-3-Clause OR MIT AND GPL-2.0"
	EXPECTED_NAME = "BSD 3-Clause \"New\" or \"Revised\" License OR MIT License AND GNU General Public License v2.0 only"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "CC-BY-NC-4.0 OR MIT AND GPL-2.0"
	EXPECTED_NAME = "Creative Commons Attribution Non Commercial 4.0 International OR MIT License AND GNU General Public License v2.0 only"
	EXPECTED_POLICY = schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// a OR b OR c

	EXP = "BSD-3-Clause OR MIT OR GPL-2.0"
	EXPECTED_NAME = "BSD 3-Clause \"New\" or \"Revised\" License OR MIT License OR GNU General Public License v2.0 only"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "CC-BY-NC-4.0 OR MIT OR GPL-2.0"
	EXPECTED_NAME = "Creative Commons Attribution Non Commercial 4.0 International OR MIT License OR GNU General Public License v2.0 only"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// a OR b WITH c

	EXP = "BSD-3-Clause OR GPL-2.0 WITH Classpath-exception-2.0"
	EXPECTED_NAME = "BSD 3-Clause \"New\" or \"Revised\" License OR GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "CC-BY-NC-4.0 OR GPL-2.0 WITH Classpath-exception-2.0"
	EXPECTED_NAME = "Creative Commons Attribution Non Commercial 4.0 International OR GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0"
	EXPECTED_NAME = "Eclipse Public License 2.0 OR GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// a WITH b AND c

	EXP = "GPL-2.0 WITH Classpath-exception-2.0 AND MIT"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 AND MIT License"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0 WITH Classpath-exception-2.0 AND CC-BY-NC-4.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 AND Creative Commons Attribution Non Commercial 4.0 International"
	EXPECTED_POLICY = schema.POLICY_DENY
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// a WITH b OR c

	EXP = "GPL-2.0 WITH Classpath-exception-2.0 OR MIT"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 OR MIT License"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0 WITH Classpath-exception-2.0 OR CC-BY-NC-4.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 OR Creative Commons Attribution Non Commercial 4.0 International"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// a WITH b WITH c

	EXP = "GPL-2.0 WITH Classpath-exception-2.0 WITH OpenJDK-assembly-exception-1.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH Classpath exception 2.0 WITH OpenJDK Assembly exception 1.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "GPL-2.0 WITH OpenJDK-assembly-exception-1.0 WITH Classpath-exception-2.0"
	EXPECTED_NAME = "GNU General Public License v2.0 only WITH OpenJDK Assembly exception 1.0 WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	// complex multiple conjunction expressions

	EXP = "Apache-2.0 AND (Apache-2.0 AND BSD-3-Clause)"
	EXPECTED_NAME = "Apache License Version 2.0 AND ( Apache License Version 2.0 AND BSD 3-Clause \"New\" or \"Revised\" License )"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "Apache-2.0 AND BSD-3-Clause AND BSD-2-Clause AND MIT AND ISC AND Unicode-TOU AND (LGPL-2.1-or-later OR CC-BY-4.0)"
	EXPECTED_NAME = "Apache License Version 2.0 AND BSD 3-Clause \"New\" or \"Revised\" License AND BSD 2-Clause \"Simplified\" License AND MIT License AND ISC License AND Unicode Terms of Use AND ( GNU Lesser General Public License v2.1 or later OR Creative Commons Attribution 4.0 International )"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)

	EXP = "EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0"
	EXPECTED_NAME = "Eclipse Public License 2.0 OR GNU General Public License v2.0 only WITH Classpath exception 2.0"
	EXPECTED_POLICY = schema.POLICY_ALLOW
	innerTestLicenseExpressionParsing(t, EXP, EXPECTED_NAME, EXPECTED_POLICY)
}
