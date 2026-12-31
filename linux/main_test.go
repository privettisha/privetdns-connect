package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestorationAndPrivateOutput(t *testing.T) {
	if operationMessage("DNS восстановлен", "") != "DNS восстановлен" {
		t.Fatal("remove output must not insert empty replacements")
	}
	if operationMessage("ошибка example.invalid", "example.invalid") != "ошибка [скрыто]" {
		t.Fatal("personal hostname not masked")
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "test.json")
	if s, err := installedStatus(state); err != nil || s["installed"] != false {
		t.Fatal("unexpected clean state")
	}
	for _, invalid := range []string{"{", "{}", "null"} {
		if err := os.WriteFile(state, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := installedStatus(state); err == nil {
			t.Fatal("corrupt backup should block installation")
		}
	}
}

func TestNewUIAssetsAndMethodChecks(t *testing.T) {
	app := &application{token: strings.Repeat("a", 48)}
	for _, route := range []string{"/", "/mark.svg", "/app.css", "/app.js", "/InterVariable.woff2", "/Inter-LICENSE.txt"} {
		r := httptest.NewRequest(http.MethodGet, route, nil)
		w := httptest.NewRecorder()
		app.handler().ServeHTTP(w, r)
		if w.Code != 200 || w.Body.Len() == 0 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("invalid asset %s", route)
		}
	}
	for _, route := range []string{"/api/install", "/api/remove"} {
		r := httptest.NewRequest(http.MethodGet, route, nil)
		w := httptest.NewRecorder()
		app.handler().ServeHTTP(w, r)
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatal("unexpected method accepted")
		}
	}
}

func TestLocalUIRequiresSession(t *testing.T) {
	app := &application{token: strings.Repeat("a", 48)}
	handler := app.handler()
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/api/status", nil)
	request.Host = "127.0.0.1:12345"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("unauthorized status: %d", response.Code)
	}
	request.Header.Set("X-PrivetDNS-Session", app.token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized status: %d", response.Code)
	}
}

func TestInstallRejectsWrongHostBeforeRunningInstaller(t *testing.T) {
	app := &application{token: strings.Repeat("a", 48)}
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:12345/api/install",
		strings.NewReader(`{"host":"https://dns.privetdns.ru/dns-query/device/secret"}`))
	request.Host = "127.0.0.1:12345"
	request.Header.Set("Origin", "http://127.0.0.1:12345")
	request.Header.Set("X-PrivetDNS-Session", app.token)
	response := httptest.NewRecorder()
	app.handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid host status: %d", response.Code)
	}
}
