package runner

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/utils/structs"
)

// Result contains the result for a host
type Result struct {
	Host       string    `json:"host,omitempty" csv:"host"`
	IP         string    `json:"ip,omitempty" csv:"ip"`
	Port       int       `json:"port,omitempty" csv:"port"`
	Protocol   string    `json:"protocol,omitempty" csv:"protocol"`
	TLS        bool      `json:"tls,omitempty" csv:"tls"`
	IsCDNIP    bool      `json:"cdn,omitempty" csv:"cdn"`
	CDNName    string    `json:"cdn-name,omitempty" csv:"cdn-name"`
	TimeStamp  time.Time `json:"timestamp,omitempty" csv:"timestamp"`
	MacAddress string    `json:"mac_address,omitempty" csv:"mac_address"`
	MacVendor  string    `json:"mac_vendor,omitempty" csv:"mac_vendor"`
	IsDeadHost bool      `json:"is_dead_host,omitempty" csv:"is_dead_host"`

	// TODO: flattening fields should be fully reworked to reuse nested structs
	// just add the service flat structure
	DeviceType  string   `json:"device_type,omitempty" csv:"device_type"`
	ExtraInfo   string   `json:"extra_info,omitempty" csv:"extra_info"`
	HighVersion string   `json:"high_version,omitempty" csv:"high_version"`
	Hostname    string   `json:"hostname,omitempty" csv:"hostname"`
	LowVersion  string   `json:"low_version,omitempty" csv:"low_version"`
	Method      string   `json:"method,omitempty" csv:"method"`
	Name        string   `json:"name,omitempty" csv:"name"`
	OSType      string   `json:"os_type,omitempty" csv:"os_type"`
	Product     string   `json:"product,omitempty" csv:"product"`
	Proto       string   `json:"proto,omitempty" csv:"proto"`
	RPCNum      string   `json:"rpc_num,omitempty" csv:"rpc_num"`
	Banner      string   `json:"banner,omitempty" csv:"banner"`
	ServiceFP   string   `json:"service_fp,omitempty" csv:"service_fp"`
	Tunnel      string   `json:"tunnel,omitempty" csv:"tunnel"`
	Version     string   `json:"version,omitempty" csv:"version"`
	Confidence  int      `json:"confidence,omitempty" csv:"confidence"`
	CPEs        []string `json:"cpes,omitempty" csv:"cpes"`

	// OS fingerprint of the host from nmap OS detection
	OS    string `json:"os,omitempty" csv:"os"`
	OSCPE string `json:"os_cpe,omitempty" csv:"os_cpe"`

	// State is set only on -port-state records for non-open ports.
	State string `json:"state,omitempty" csv:"state"`
}

// TODO:
// - Many structures like the following one appears redundant and to complicate the codebase
// - Dynamic fields filtering seems to be out of scope of the tool, complicating output handling
type jsonResult struct {
	Host       string    `json:"host,omitempty" csv:"host"`
	IP         string    `json:"ip,omitempty" csv:"ip"`
	IsCDNIP    bool      `json:"cdn,omitempty" csv:"cdn"`
	CDNName    string    `json:"cdn-name,omitempty" csv:"cdn-name"`
	TimeStamp  time.Time `json:"timestamp,omitempty" csv:"timestamp"`
	Port       int       `json:"port"`
	Protocol   string    `json:"protocol"`
	TLS        bool      `json:"tls"`
	MacAddress string    `json:"mac_address,omitempty" csv:"mac_address"`
	MacVendor  string    `json:"mac_vendor,omitempty" csv:"mac_vendor"`
	IsDeadHost bool      `json:"is_dead_host,omitempty" csv:"is_dead_host"`

	// TODO: flattening fields should be fully reworked to reuse nested structs
	// just add the service flat structure
	DeviceType  string   `json:"device_type,omitempty"`
	ExtraInfo   string   `json:"extra_info,omitempty"`
	HighVersion string   `json:"high_version,omitempty"`
	Hostname    string   `json:"hostname,omitempty"`
	LowVersion  string   `json:"low_version,omitempty"`
	Method      string   `json:"method,omitempty"`
	Name        string   `json:"name,omitempty"`
	OSType      string   `json:"os_type,omitempty"`
	Product     string   `json:"product,omitempty"`
	Proto       string   `json:"proto,omitempty"`
	RPCNum      string   `json:"rpc_num,omitempty"`
	Banner      string   `json:"banner,omitempty"`
	ServiceFP   string   `json:"service_fp,omitempty"`
	Tunnel      string   `json:"tunnel,omitempty"`
	Version     string   `json:"version,omitempty"`
	Confidence  int      `json:"confidence,omitempty"`
	CPEs        []string `json:"cpes,omitempty"`

	OS    string `json:"os,omitempty"`
	OSCPE string `json:"os_cpe,omitempty"`

	State string `json:"state,omitempty"`
}

func (r *Result) JSON(excludedFields []string) ([]byte, error) {
	data := jsonResult{}
	data.TimeStamp = r.TimeStamp
	if r.Host != r.IP {
		data.Host = r.Host
	}
	data.IP = r.IP
	data.IsCDNIP = r.IsCDNIP
	data.CDNName = r.CDNName
	data.Port = r.Port
	data.Protocol = r.Protocol
	data.TLS = r.TLS
	data.MacAddress = r.MacAddress
	data.MacVendor = r.MacVendor
	data.IsDeadHost = r.IsDeadHost

	// copy the service fields
	data.DeviceType = r.DeviceType
	data.ExtraInfo = r.ExtraInfo
	data.HighVersion = r.HighVersion
	data.Hostname = r.Hostname
	data.LowVersion = r.LowVersion
	data.Method = r.Method
	data.Name = r.Name
	data.OSType = r.OSType
	data.Product = r.Product
	data.Proto = r.Proto
	data.RPCNum = r.RPCNum
	data.Banner = r.Banner
	data.ServiceFP = r.ServiceFP
	data.Tunnel = r.Tunnel
	data.Version = r.Version
	data.Confidence = r.Confidence
	data.CPEs = r.CPEs
	data.OS = r.OS
	data.OSCPE = r.OSCPE
	data.State = r.State

	if len(excludedFields) == 0 {
		return json.Marshal(data)
	}

	filteredMap, err := structs.FilterStructToMap(data, nil, excludedFields)
	if err != nil {
		return nil, err
	}

	return json.Marshal(filteredMap)
}

var NumberOfCsvFieldsErr = errors.New("exported fields don't match csv tags")

// CSVHeaders returns the csv column names for the given exclusions. The list
// is computed per call: keeping it in package-level state made a column added
// by an earlier call survive a later call that excluded it, silently ignoring
// the exclusion (and racing concurrent writers).
func (r *Result) CSVHeaders(excludedFields []string) ([]string, error) {
	ty := reflect.TypeOf(*r)
	headers := make([]string, 0, ty.NumField())
	for i := 0; i < ty.NumField(); i++ {
		field := ty.Field(i)
		csvTag := field.Tag.Get("csv")
		if csvTag == "" {
			continue
		}
		if !isExcludedCSVField(excludedFields, field.Name, csvTag) {
			headers = append(headers, csvTag)
		}
	}
	return headers, nil
}

// isExcludedCSVField reports whether -eof names the field, either as -lof
// lists it (the field name, case-insensitive like the JSON filter) or by its
// csv tag.
func isExcludedCSVField(excludedFields []string, fieldName, csvTag string) bool {
	for _, excluded := range excludedFields {
		if strings.EqualFold(excluded, fieldName) || strings.EqualFold(excluded, csvTag) {
			return true
		}
	}
	return false
}

func (r *Result) CSVFields(excludedFields []string) ([]string, error) {
	data := *r

	var fields []string
	vl := reflect.ValueOf(data)
	ty := reflect.TypeOf(data)
	for i := 0; i < vl.NumField(); i++ {
		field := vl.Field(i)
		csvTag := ty.Field(i).Tag.Get("csv")
		// Selected by the same exclusion rule as CSVHeaders, so a row
		// always has exactly the columns its header lists.
		if csvTag != "" && !isExcludedCSVField(excludedFields, ty.Field(i).Name, csvTag) {
			var fieldStr string
			if ty.Field(i).Name == "CPEs" {
				fieldStr = strings.Join(data.CPEs, ";")
			} else {
				fieldStr = fmt.Sprint(field.Interface())
			}
			fields = append(fields, fieldStr)
		}
	}
	return fields, nil
}

// WriteHostOutput writes the output list of host ports to an io.Writer.
// When a port has service information, it is appended in brackets.
func WriteHostOutput(host string, ports []*port.Port, outputCDN bool, cdnName string, writer io.Writer) error {
	bufwriter := bufio.NewWriter(writer)
	sb := &strings.Builder{}

	for _, p := range ports {
		sb.WriteString(net.JoinHostPort(host, strconv.Itoa(p.Port)))
		if serviceInfo := formatServiceInfo(p.Service); serviceInfo != "" {
			sb.WriteString(" [")
			sb.WriteString(serviceInfo)
			sb.WriteString("]")
		}
		if outputCDN && cdnName != "" {
			sb.WriteString(" [" + cdnName + "]")
		}
		sb.WriteString("\n")
		_, err := bufwriter.WriteString(sb.String())
		if err != nil {
			_ = bufwriter.Flush()
			return err
		}
		sb.Reset()
	}
	return bufwriter.Flush()
}

// WriteJSONOutput writes the output list of subdomain in JSON to an io.Writer
func WriteJSONOutput(host, ip string, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, excludedFields []string, writer io.Writer) error {
	return WriteJSONOutputWithMac(host, ip, "", ports, outputCDN, isCdn, cdnName, excludedFields, writer)
}

// WriteJSONOutputWithMac writes the output list of subdomain in JSON to an io.Writer with MAC address
func WriteJSONOutputWithMac(host, ip, macAddress string, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, excludedFields []string, writer io.Writer) error {
	return writeJSONOutputWithOS(host, ip, macAddress, nil, ports, outputCDN, isCdn, cdnName, excludedFields, writer)
}

func writeJSONOutputWithOS(host, ip, macAddress string, osfp *result.OSFingerprint, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, excludedFields []string, writer io.Writer) error {
	result := &Result{
		Host:       host,
		IP:         ip,
		MacAddress: macAddress,
		MacVendor:  vendorFromMAC(macAddress),
		TimeStamp:  time.Now().UTC(),
	}
	result.setOS(osfp)
	if outputCDN {
		result.IsCDNIP = isCdn
		result.CDNName = cdnName
	}

	if len(ports) == 0 {
		b, err := result.JSON(excludedFields)
		if err != nil {
			return err
		}
		_, err = writer.Write(append(b, '\n'))
		return err
	}

	for _, p := range ports {
		result.Port = p.Port
		result.Protocol = p.Protocol.String()
		//nolint
		result.TLS = p.TLS

		copyServiceFields(result, p.Service)

		b, err := result.JSON(excludedFields)
		if err != nil {
			return err
		}

		if _, err := writer.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// WriteCsvOutput writes the output list of subdomain in csv format to an io.Writer
func WriteCsvOutput(host, ip string, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, header bool, excludedFields []string, writer io.Writer) error {
	return WriteCsvOutputWithMac(host, ip, "", ports, outputCDN, isCdn, cdnName, header, excludedFields, writer)
}

// WriteCsvOutputWithMac writes the output list of subdomain in csv format to an io.Writer with MAC address
func WriteCsvOutputWithMac(host, ip, macAddress string, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, header bool, excludedFields []string, writer io.Writer) error {
	return writeCsvOutputWithOS(host, ip, macAddress, nil, ports, outputCDN, isCdn, cdnName, header, excludedFields, writer)
}

func writeCsvOutputWithOS(host, ip, macAddress string, osfp *result.OSFingerprint, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, header bool, excludedFields []string, writer io.Writer) error {
	encoder := csv.NewWriter(writer)
	data := &Result{IP: ip, MacAddress: macAddress, TimeStamp: time.Now().UTC(), Port: 0, Protocol: protocol.TCP.String(), TLS: false}
	data.MacVendor = vendorFromMAC(macAddress)
	data.setOS(osfp)
	if host != ip {
		data.Host = host
	}
	if outputCDN {
		data.IsCDNIP = isCdn
		data.CDNName = cdnName
	}
	var firstErr error
	keepFirst := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	if header {
		keepFirst(writeCSVHeaders(data, encoder, excludedFields))
	}

	if len(ports) == 0 {
		keepFirst(writeCSVRow(data, encoder, excludedFields))
	} else {
		for _, p := range ports {
			data.Port = p.Port
			data.Protocol = p.Protocol.String()
			//nolint
			data.TLS = p.TLS

			copyServiceFields(data, p.Service)

			keepFirst(writeCSVRow(data, encoder, excludedFields))
		}
	}
	// csv.Writer buffers: a failed write to the underlying writer is only
	// reported by Flush/Error, so it must be checked here.
	encoder.Flush()
	keepFirst(encoder.Error())
	return firstErr
}

func writeCSVHeaders(data *Result, writer *csv.Writer, excludedFields []string) error {
	headers, err := data.CSVHeaders(excludedFields)
	if err != nil {
		gologger.Error().Msg(err.Error())
		return err
	}

	if err := writer.Write(headers); err != nil {
		errMsg := errors.Wrap(err, "Could not write headers")
		gologger.Error().Msg(errMsg.Error())
		return errMsg
	}
	return nil
}

func writeCSVRow(data *Result, writer *csv.Writer, excludedFields []string) error {
	rowData, err := data.CSVFields(excludedFields)
	if err != nil {
		gologger.Error().Msg(err.Error())
		return err
	}
	if err := writer.Write(rowData); err != nil {
		errMsg := errors.Wrap(err, "Could not write row")
		gologger.Error().Msg(errMsg.Error())
		return errMsg
	}
	return nil
}

// setOS copies the host's OS fingerprint, if any, into the output fields.
func (r *Result) setOS(osfp *result.OSFingerprint) {
	if osfp == nil {
		return
	}
	r.OS = osfp.OSDetails
	r.OSCPE = osfp.OSCPE
}

// copyServiceFields copies all service fields from service to result, or clears them if service is nil.
func copyServiceFields(result *Result, service *port.Service) {
	var s *port.Service
	if service != nil {
		s = service
	} else {
		s = &port.Service{}
	}

	result.DeviceType = s.DeviceType
	result.ExtraInfo = s.ExtraInfo
	result.HighVersion = s.HighVersion
	result.Hostname = s.Hostname
	result.LowVersion = s.LowVersion
	result.Method = s.Method
	result.Name = s.Name
	result.OSType = s.OSType
	result.Product = s.Product
	result.Proto = s.Proto
	result.RPCNum = s.RPCNum
	result.Banner = s.Banner
	result.ServiceFP = s.ServiceFP
	result.Tunnel = s.Tunnel
	result.Version = s.Version
	result.Confidence = s.Confidence
	result.CPEs = s.CPEs
}

func formatServiceInfo(svc *port.Service) string {
	if svc == nil || svc.Name == "" {
		return ""
	}
	parts := []string{svc.Name}
	if svc.Product != "" {
		if svc.Version != "" {
			parts = append(parts, svc.Product+"/"+svc.Version)
		} else {
			parts = append(parts, svc.Product)
		}
	}
	return strings.Join(parts, " ")
}
