package main

import (
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

// findBrowser looks for a Chromium-based browser that can print to PDF.
// POSTCURVE_BROWSER overrides the search.
func findBrowser() string {
	if b := os.Getenv("POSTCURVE_BROWSER"); b != "" {
		return b
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "LocalAppData"} {
			base := os.Getenv(env)
			if base == "" {
				continue
			}
			candidates = append(candidates,
				filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
				filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"))
		}
	case "darwin":
		candidates = []string{
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	default:
		for _, n := range []string{"microsoft-edge", "google-chrome", "chromium", "chromium-browser"} {
			if p, err := exec.LookPath(n); err == nil {
				candidates = append(candidates, p)
			}
		}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// printPDF renders an HTML file to PDF with a headless browser.
func printPDF(htmlPath, pdfPath string) error {
	browser := findBrowser()
	if browser == "" {
		return errors.New("no Microsoft Edge or Google Chrome found")
	}
	absHTML, err := filepath.Abs(htmlPath)
	if err != nil {
		return err
	}
	absPDF, err := filepath.Abs(pdfPath)
	if err != nil {
		return err
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(absHTML)}
	if runtime.GOOS == "windows" {
		u.Path = "/" + u.Path
	}
	profile, err := os.MkdirTemp("", "postcurve-browser-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(profile)
	os.Remove(absPDF)
	args := []string{"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--user-data-dir=" + profile, "--no-pdf-header-footer", "--print-to-pdf-no-header",
		"--print-to-pdf=" + absPDF}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		args = append(args, "--no-sandbox") // Chrome won't start as root otherwise
	}
	cmd := exec.Command(browser, append(args, u.String())...)
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(90 * time.Second):
		cmd.Process.Kill()
		return errors.New("the browser took too long")
	}
	if st, err := os.Stat(absPDF); err != nil || st.Size() == 0 {
		return errors.New("the browser didn't write the PDF")
	}
	return nil
}
