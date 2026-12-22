package live

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
)

// What IIS says of itself, read without a call to it: appcmd's XML lists the states, applicationHost.config what starts
// by itself and which application pools a website uses.

const defaultPool = "DefaultAppPool"

// parseStates reads the states of `appcmd list apppool /xml` or `list site /xml` by name.
func parseStates(raw []byte) (map[string]State, []string, error) {
	var doc struct {
		Pools []struct {
			Name  string `xml:"APPPOOL.NAME,attr"`
			State string `xml:"state,attr"`
		} `xml:"APPPOOL"`
		Sites []struct {
			Name  string `xml:"SITE.NAME,attr"`
			State string `xml:"state,attr"`
		} `xml:"SITE"`
		Errors []struct {
			Message string `xml:"message,attr"`
		} `xml:"ERROR"`
	}
	if err := decodeXML(raw, &doc); err != nil {
		return nil, nil, err
	}
	if len(doc.Errors) > 0 {
		return nil, nil, errors.New("appcmd: " + doc.Errors[0].Message)
	}
	states := map[string]State{}
	var names []string
	add := func(name, state string) {
		if name != "" {
			names = append(names, name)
			states[name] = iisState(state)
		}
	}
	for _, p := range doc.Pools {
		add(p.Name, p.State)
	}
	for _, s := range doc.Sites {
		add(s.Name, s.State)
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
