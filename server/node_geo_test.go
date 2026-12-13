package main

import "testing"

func TestGeoSiteZoneRouting(t *testing.T) {
	rule := nodeRoute{Selectors: []string{"geosite:category-ru"}, Exit: nodeRoutingEntry}
	s := exitSettings{RoutingProfiles: []nodeRoutingProfile{{ID: "12345678", Name: "RU", Rules: []nodeRoute{rule}}}}
	for _, d := range []string{"*.ru", "*.xn--p1ai", "*.example.org", "ru", "*.", "*.123", "*.-bad", "*.*.ru", "*.xn--"} {
		s.RoutingProfiles[0].Rules[0].Domains = []string{d}
		want := d == "*.ru" || d == "*.xn--p1ai" || d == "*.example.org"
		if err := s.validateRouting(); (err == nil) != want {
			t.Errorf("%q: %v", d, err)
		}
	}
	if !matchesRoutingDomain("*.ru", "example.ru") || matchesRoutingDomain("*.ru", "example.ru.net") || matchesRoutingDomain("*.ru", "notru") {
		t.Fatal("wrong zone boundary")
	}
}
