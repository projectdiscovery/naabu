package runner

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteHostOutput(t *testing.T) {
	host := "127.0.0.1"
	ports := []*port.Port{
		{Port: 80, Protocol: protocol.TCP},
		{Port: 8080, Protocol: protocol.TCP},
	}
	var s string
	buf := bytes.NewBufferString(s)
	assert.Nil(t, WriteHostOutput(host, ports, false, "", buf))
	assert.Contains(t, buf.String(), "127.0.0.1:80")
	assert.Contains(t, buf.String(), "127.0.0.1:8080")
}

func TestWriteJSONOutput(t *testing.T) {
	host := "localhost"
	ip := "127.0.0.1"
	ports := []*port.Port{
		{Port: 80, Protocol: protocol.TCP},
		{Port: 8080, Protocol: protocol.TCP},
	}
	var s string
	buf := bytes.NewBufferString(s)
	assert.Nil(t, WriteJSONOutput(host, ip, ports, true, false, "", nil, buf))
	assert.Equal(t, 3, len(strings.Split(buf.String(), "\n")))
}

func TestWriteOutputWithMacIncludesVendor(t *testing.T) {
	const ip = "192.168.0.1"
	const mac = "00:00:0c:aa:bb:cc"
	ports := []*port.Port{{Port: 443, Protocol: protocol.TCP}}

	csvColumn := func(t *testing.T, raw string, name string) string {
		t.Helper()
		records, err := csv.NewReader(strings.NewReader(raw)).ReadAll()
		require.NoError(t, err)
		require.Len(t, records, 2)
		for i, header := range records[0] {
			if header == name {
				return records[1][i]
			}
		}
		t.Fatalf("CSV output is missing the %q column", name)
		return ""
	}

	t.Run("JSON with ports", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, WriteJSONOutputWithMac(ip, ip, mac, ports, false, false, "", nil, &buf))

		var row Result
		require.NoError(t, json.Unmarshal(buf.Bytes(), &row))
		assert.Equal(t, mac, row.MacAddress)
		assert.Contains(t, row.MacVendor, "Cisco", "mac_vendor in JSON output")
		assert.Equal(t, 443, row.Port)
	})

	t.Run("JSON without ports", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, WriteJSONOutputWithMac(ip, ip, mac, nil, false, false, "", nil, &buf))

		var row Result
		require.NoError(t, json.Unmarshal(buf.Bytes(), &row))
		assert.Equal(t, mac, row.MacAddress)
		assert.Contains(t, row.MacVendor, "Cisco", "mac_vendor in JSON output without ports")
		assert.Zero(t, row.Port)
	})

	t.Run("CSV with ports", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, WriteCsvOutputWithMac(ip, ip, mac, ports, false, false, "", true, nil, &buf))

		assert.Equal(t, mac, csvColumn(t, buf.String(), "mac_address"))
		assert.Contains(t, csvColumn(t, buf.String(), "mac_vendor"), "Cisco", "mac_vendor in CSV output with ports")
		assert.Equal(t, "443", csvColumn(t, buf.String(), "port"))
	})

	t.Run("CSV without ports", func(t *testing.T) {
		var buf bytes.Buffer
		require.NoError(t, WriteCsvOutputWithMac(ip, ip, mac, nil, false, false, "", true, nil, &buf))

		assert.Equal(t, mac, csvColumn(t, buf.String(), "mac_address"))
		assert.Contains(t, csvColumn(t, buf.String(), "mac_vendor"), "Cisco", "mac_vendor in CSV output without ports")
	})

	t.Run("empty and unknown MAC omit vendor", func(t *testing.T) {
		for _, badMAC := range []string{"", "02:00:00:00:00:01"} {
			var jsonBuf bytes.Buffer
			require.NoError(t, WriteJSONOutputWithMac(ip, ip, badMAC, ports, false, false, "", nil, &jsonBuf))
			var parsed map[string]interface{}
			require.NoError(t, json.Unmarshal(jsonBuf.Bytes(), &parsed))
			_, hasVendor := parsed["mac_vendor"]
			assert.False(t, hasVendor, "mac_vendor should be omitted for %q", badMAC)

			var csvBuf bytes.Buffer
			require.NoError(t, WriteCsvOutputWithMac(ip, ip, badMAC, ports, false, false, "", true, nil, &csvBuf))
			assert.Empty(t, csvColumn(t, csvBuf.String(), "mac_vendor"), "mac_vendor should be empty in CSV for %q", badMAC)
		}
	})

	t.Run("onReceive JSON and CSV include vendor", func(t *testing.T) {
		for _, asCSV := range []bool{false, true} {
			runner := newConnectRunner(t)
			runner.options.JSON = !asCSV
			runner.options.CSV = asCSV

			buf := &bytes.Buffer{}
			gologger.DefaultLogger.SetWriter(captureWriter{buf: buf})
			gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
			t.Cleanup(func() {
				gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
				gologger.DefaultLogger.SetWriter(writer.NewCLI())
			})

			runner.onReceive(&result.HostResult{
				IP:         ip,
				MacAddress: mac,
				Ports:      ports,
			})

			if asCSV {
				assert.Equal(t, mac, csvColumn(t, buf.String(), "mac_address"))
				assert.Contains(t, csvColumn(t, buf.String(), "mac_vendor"), "Cisco")
			} else {
				var row Result
				require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &row))
				assert.Equal(t, mac, row.MacAddress)
				assert.Contains(t, row.MacVendor, "Cisco")
			}
		}
	})
}

func TestCopyServiceFieldsWithService(t *testing.T) {
	svc := &port.Service{
		Name:      "ssh",
		Product:   "OpenSSH",
		Version:   "8.9",
		ExtraInfo: "protocol 2.0",
		OSType:    "Linux",
		Banner:    "SSH-2.0-OpenSSH_8.9",
		ServiceFP: "SSH-2.0-OpenSSH_8.9",
		Method:    "probe",
		CPEs:      []string{"cpe:/a:openbsd:openssh:8.9"},
	}

	result := &Result{}
	copyServiceFields(result, svc)

	assert.Equal(t, "ssh", result.Name)
	assert.Equal(t, "OpenSSH", result.Product)
	assert.Equal(t, "8.9", result.Version)
	assert.Equal(t, "protocol 2.0", result.ExtraInfo)
	assert.Equal(t, "Linux", result.OSType)
	assert.Equal(t, "SSH-2.0-OpenSSH_8.9", result.Banner)
	assert.Equal(t, "SSH-2.0-OpenSSH_8.9", result.ServiceFP)
	assert.Equal(t, "probe", result.Method)
	assert.Equal(t, []string{"cpe:/a:openbsd:openssh:8.9"}, result.CPEs)
}

func TestCopyServiceFieldsNilService(t *testing.T) {
	result := &Result{
		Name:    "leftover",
		Product: "leftover",
		CPEs:    []string{"leftover"},
	}
	copyServiceFields(result, nil)

	assert.Empty(t, result.Name, "should clear Name when service is nil")
	assert.Empty(t, result.Product, "should clear Product when service is nil")
	assert.Nil(t, result.CPEs, "should clear CPEs when service is nil")
}

func TestCopyServiceFieldsEmptyService(t *testing.T) {
	result := &Result{Name: "old"}
	copyServiceFields(result, &port.Service{})

	assert.Empty(t, result.Name)
	assert.Empty(t, result.Product)
	assert.Nil(t, result.CPEs)
}

func TestCopyServiceFieldsCPEsMultiple(t *testing.T) {
	svc := &port.Service{
		Name: "mysql",
		CPEs: []string{"cpe:/a:oracle:mysql:8.0", "cpe:/a:mysql:mysql:8.0"},
	}

	result := &Result{}
	copyServiceFields(result, svc)
	assert.Equal(t, 2, len(result.CPEs))
}

func TestWriteJSONOutputWithServiceInfo(t *testing.T) {
	host := "example.com"
	ip := "93.184.216.34"
	ports := []*port.Port{
		{
			Port:     22,
			Protocol: protocol.TCP,
			Service: &port.Service{
				Name:    "ssh",
				Product: "OpenSSH",
				Version: "8.9",
				Method:  "probe",
				Banner:  "SSH-2.0-OpenSSH_8.9",
				CPEs:    []string{"cpe:/a:openbsd:openssh:8.9"},
			},
		},
	}

	var buf bytes.Buffer
	err := WriteJSONOutput(host, ip, ports, false, false, "", nil, &buf)
	require.NoError(t, err)

	var parsed map[string]interface{}
	err = json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &parsed)
	require.NoError(t, err)

	assert.Equal(t, "ssh", parsed["name"])
	assert.Equal(t, "OpenSSH", parsed["product"])
	assert.Equal(t, "8.9", parsed["version"])
	assert.Equal(t, "probe", parsed["method"])
	assert.Equal(t, "SSH-2.0-OpenSSH_8.9", parsed["banner"])
	assert.NotContains(t, parsed, "service_fp")

	cpesRaw, ok := parsed["cpes"]
	require.True(t, ok, "JSON output should include cpes field")
	cpes := cpesRaw.([]interface{})
	assert.Len(t, cpes, 1)
	assert.Equal(t, "cpe:/a:openbsd:openssh:8.9", cpes[0])
}

// Every CSV row must have one value per header, with the service fields under
// their own columns.
func TestWriteCsvOutputHeaderMatchesRows(t *testing.T) {
	ports := []*port.Port{
		{
			Port:     22,
			Protocol: protocol.TCP,
			Service: &port.Service{
				Name:    "ssh",
				Product: "OpenSSH",
				Banner:  "SSH-2.0-OpenSSH_8.9",
			},
		},
	}

	var buf bytes.Buffer
	require.NoError(t, WriteCsvOutput("example.com", "93.184.216.34", ports, false, false, "", true, nil, &buf))

	records, err := csv.NewReader(&buf).ReadAll()
	require.NoError(t, err)
	require.Len(t, records, 2)
	header, row := records[0], records[1]
	require.Len(t, row, len(header))
	require.NotContains(t, header, "")

	column := func(name string) string {
		for i, h := range header {
			if h == name {
				return row[i]
			}
		}
		t.Fatalf("no %q column in %v", name, header)
		return ""
	}
	assert.Equal(t, "22", column("port"))
	assert.Equal(t, "ssh", column("name"))
	assert.Equal(t, "OpenSSH", column("product"))
	assert.Equal(t, "SSH-2.0-OpenSSH_8.9", column("banner"))
}

// -eof drops a CSV column whether it names the field as -lof lists it
// ("devicetype"), in any case ("MacAddress"), or by its csv tag ("product").
func TestWriteCsvOutputExcludedFields(t *testing.T) {
	ports := []*port.Port{
		{
			Port:     22,
			Protocol: protocol.TCP,
			Service:  &port.Service{Name: "ssh", Product: "OpenSSH", DeviceType: "router"},
		},
	}

	var buf bytes.Buffer
	require.NoError(t, WriteCsvOutput("example.com", "93.184.216.34", ports, false, false, "", true, []string{"devicetype", "MacAddress", "product"}, &buf))

	records, err := csv.NewReader(&buf).ReadAll()
	require.NoError(t, err)
	require.Len(t, records, 2)
	header, row := records[0], records[1]
	require.Len(t, row, len(header))
	require.NotContains(t, header, "device_type")
	require.NotContains(t, header, "mac_address")
	require.NotContains(t, header, "product")
	require.Contains(t, header, "name")
}

func TestWriteJSONOutputWithoutService(t *testing.T) {
	host := "example.com"
	ip := "93.184.216.34"
	ports := []*port.Port{
		{Port: 80, Protocol: protocol.TCP},
	}

	var buf bytes.Buffer
	err := WriteJSONOutput(host, ip, ports, false, false, "", nil, &buf)
	require.NoError(t, err)

	var parsed map[string]interface{}
	err = json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &parsed)
	require.NoError(t, err)

	_, hasName := parsed["name"]
	assert.False(t, hasName, "name should be omitted when no service")
	_, hasCPEs := parsed["cpes"]
	assert.False(t, hasCPEs, "cpes should be omitted when no service")
}

func TestResultJSONIncludesCPEs(t *testing.T) {
	r := &Result{
		IP:       "127.0.0.1",
		Port:     22,
		Protocol: "tcp",
		Name:     "ssh",
		Product:  "OpenSSH",
		Version:  "8.9",
		CPEs:     []string{"cpe:/a:openbsd:openssh:8.9"},
	}

	b, err := r.JSON(nil)
	require.NoError(t, err)

	var parsed map[string]interface{}
	err = json.Unmarshal(b, &parsed)
	require.NoError(t, err)

	cpesRaw, ok := parsed["cpes"]
	require.True(t, ok, "JSON should contain cpes")
	cpes := cpesRaw.([]interface{})
	assert.Len(t, cpes, 1)
	assert.Equal(t, "cpe:/a:openbsd:openssh:8.9", cpes[0])
}

func TestResultJSONOmitsCPEsWhenEmpty(t *testing.T) {
	r := &Result{
		IP:       "127.0.0.1",
		Port:     80,
		Protocol: "tcp",
	}

	b, err := r.JSON(nil)
	require.NoError(t, err)

	var parsed map[string]interface{}
	err = json.Unmarshal(b, &parsed)
	require.NoError(t, err)

	_, hasCPEs := parsed["cpes"]
	assert.False(t, hasCPEs, "cpes should be omitted when empty")
}

func TestResultJSONDeadHostAndMacVendor(t *testing.T) {
	r := &Result{
		IP:         "192.168.1.10",
		MacAddress: "00:00:0c:11:22:33",
		MacVendor:  "Cisco Systems, Inc",
		IsDeadHost: true,
	}

	b, err := r.JSON(nil)
	require.NoError(t, err)

	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(b, &parsed))

	assert.Equal(t, true, parsed["is_dead_host"])
	assert.Equal(t, "00:00:0c:11:22:33", parsed["mac_address"])
	assert.Equal(t, "Cisco Systems, Inc", parsed["mac_vendor"])
}

func TestResultJSONOmitsDeadHostWhenAlive(t *testing.T) {
	r := &Result{IP: "192.168.1.10", Port: 80, Protocol: "tcp"}

	b, err := r.JSON(nil)
	require.NoError(t, err)

	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(b, &parsed))

	_, hasDead := parsed["is_dead_host"]
	assert.False(t, hasDead, "is_dead_host should be omitted for alive hosts")
	_, hasVendor := parsed["mac_vendor"]
	assert.False(t, hasVendor, "mac_vendor should be omitted when empty")
}

func TestVendorFromMAC(t *testing.T) {
	assert.Empty(t, vendorFromMAC(""))
	// 00:00:0C is a well-known IEEE OUI assigned to Cisco
	assert.Contains(t, vendorFromMAC("00:00:0c:aa:bb:cc"), "Cisco")
}

func TestWriteHostOutputIPv6(t *testing.T) {
	ports := []*port.Port{{Port: 80, Protocol: protocol.TCP}}
	buf := bytes.NewBufferString("")
	assert.Nil(t, WriteHostOutput("2001:db8::1", ports, false, "", buf))
	assert.Equal(t, "[2001:db8::1]:80\n", buf.String())
}
