package live

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
)

// What IIS says of itself, read without a call to it: appcmd lists the states, applicationHost.config what starts
// by itself and which application pools a website uses.

const defaultPool = "DefaultAppPool"

// listArgs asks for names, bindings and states, which is what appcmd prints when no format is named. Its XML could carry
// the passwords of the configuration as well, so whoever watches the host takes a call for that as an attack.
func listArgs(object string) []string { return []string{"list", object} }

// unitLine is one website or application pool, as in SITE "shop" (id:1,bindings:http/*:80:,state:Started). IIS takes no
// quote in a name and no colon in that of a pool, and the state stands last.
var unitLine = regexp.MustCompile(`^(?:SITE|APPPOOL) "(.+)" \(.*\bstate:(\w+)\)$`)

// parseStates reads the states of `appcmd list apppool` or `list site` by name. Anything else it prints is its error.
func parseStates(raw []byte) (map[string]State, []string, error) {
	states := map[string]State{}
	var names []string
	for line := range strings.Lines(string(raw)) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		m := unitLine.FindStringSubmatch(line)
		if m == nil {
			return nil, nil, errors.New("appcmd: " + excerpt(raw, nil))
		}
		names = append(names, m[1])
		states[m[1]] = iisState(m[2])
	}
	return states, names, nil
}

func iisState(s string) State {
	switch strings.ToLower(s) {
	case "started":
		return StateRunning
	case "stopped":
		return StateStopped
	case "starting":
		return StateStarting
	case "stopping":
		return StateStopping
	}
	return StateUnknown
}

type iisConfig struct {
	poolStart map[string]Start
	siteStart map[string]Start
	sitePools map[string][]string
}

func parseIISConfig(raw []byte) (iisConfig, error) {
	type application struct {
		Pool string `xml:"applicationPool,attr"`
	}
	var doc struct {
		Pools struct {
			Defaults struct {
				AutoStart string `xml:"autoStart,attr"`
			} `xml:"applicationPoolDefaults"`
			Add []struct {
				Name      string `xml:"name,attr"`
				AutoStart string `xml:"autoStart,attr"`
			} `xml:"add"`
		} `xml:"system.applicationHost>applicationPools"`
		Sites struct {
			SiteDefaults struct {
				AutoStart string `xml:"serverAutoStart,attr"`
			} `xml:"siteDefaults"`
			AppDefaults application `xml:"applicationDefaults"`
			Site        []struct {
				Name        string        `xml:"name,attr"`
				AutoStart   string        `xml:"serverAutoStart,attr"`
				AppDefaults application   `xml:"applicationDefaults"`
				Apps        []application `xml:"application"`
			} `xml:"site"`
		} `xml:"system.applicationHost>sites"`
	}
	if err := decodeXML(raw, &doc); err != nil {
		return iisConfig{}, err
	}
	out := iisConfig{poolStart: map[string]Start{}, siteStart: map[string]Start{}, sitePools: map[string][]string{}}
	for _, p := range doc.Pools.Add {
		out.poolStart[p.Name] = autoStart(p.AutoStart, doc.Pools.Defaults.AutoStart)
	}
	for _, s := range doc.Sites.Site {
		out.siteStart[s.Name] = autoStart(s.AutoStart, doc.Sites.SiteDefaults.AutoStart)
		pools := []string{}
		for _, a := range s.Apps {
			pool := firstSet(a.Pool, s.AppDefaults.Pool, doc.Sites.AppDefaults.Pool, defaultPool)
			if !slices.Contains(pools, pool) && len(pools) < MaxUses {
				pools = append(pools, pool)
			}
		}
		out.sitePools[s.Name] = pools
	}
	return out, nil
}

// autoStart: IIS starts what does not say otherwise.
func autoStart(own, defaults string) Start {
	if strings.EqualFold(firstSet(own, defaults), "false") {
		return StartManual
	}
	return StartAuto
}

func firstSet(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func decodeXML(raw []byte, into any) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	return dec.Decode(into)
}

const maxExcerpt = 500

func excerpt(out []byte, err error) string {
	text := strings.Join(strings.Fields(string(out)), " ")
	if text == "" {
		return err.Error()
	}
	if len(text) > maxExcerpt {
		text = strings.ToValidUTF8(text[:maxExcerpt], "")
	}
	return text
}
