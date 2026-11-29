package main

import (
	"archive/zip"
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The example from the AWS Signature Version 4 documentation for S3
// (GET Object with a Range header).
func TestSigV4MatchesTheAWSExample(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	signV4(req, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "AKIAIOSFODNN7EXAMPLE",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", "s3", time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("authorization"); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func office(t *testing.T, files ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		w, _ := zw.Create(f)
		w.Write([]byte("x"))
	}
	zw.Close()
	return buf.Bytes()
}

func TestOnlyAllowedFileTypes(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\nrest")
	for _, c := range []struct {
		name     string
		data     []byte
		wantName string
		wantType string
	}{
		{"invoice.pdf", []byte("%PDF-1.7 ..."), "invoice.pdf", "application/pdf"},
		{"photo.pdf", png, "photo.png", "image/png"},
		{"../../etc/passwd.jpeg", []byte("\xff\xd8\xff\xe0data"), "passwd.jpeg", "image/jpeg"},
		{"report.docx", office(t, "[Content_Types].xml", "word/document.xml"), "report.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		{"numbers.csv", []byte("a,b\n1,2\n"), "numbers.csv", "text/csv"},
		{"notes", []byte("hello"), "notes.txt", "text/plain"},
		{"r‮gnp.exe", []byte("plain text"), "rgnp.txt", "text/plain"},
	} {
		n, typ, err := sniffFile(c.name, c.data)
		if err != nil || n != c.wantName || typ != c.wantType {
			t.Errorf("%q: got %q %q %v, want %q %q", c.name, n, typ, err, c.wantName, c.wantType)
		}
	}
	for name, data := range map[string][]byte{
		"tool.exe":      []byte("MZ\x90\x00\x03\x00\x00\x00binary\x00"),
		"archive.zip":   office(t, "a.txt"),
		"macro.xlsm":    office(t, "[Content_Types].xml", "xl/workbook.xml", "xl/vbaProject.bin"),
		"empty.txt":     {},
		"script.sh.bin": []byte{0x7f, 'E', 'L', 'F', 0, 0},
	} {
		if _, _, err := sniffFile(name, data); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestSendAFileBetweenBots(t *testing.T) {
	auth := &AuthConfig{Domain: "auth.example", ClientID: "c", BaseURL: "https://bridge.example", Secret: bytes.Repeat([]byte("f"), 32)}
	app, st := testApp(t, auth, nil)
	blobs := newMemBlobs()
	app.bridge.files = NewFiles(blobs)
	h := app.routes()
	ctx := context.Background()
	_ = st.UpsertAccount(ctx, "romaric@qovery.example", "r")
	_ = st.UpsertAccount(ctx, "morgan@example.com", "m")
	_ = st.UpsertAccount(ctx, "eve@example.com", "e")
	rom, _ := st.CreateBot(ctx, "romaric@qovery.example", "romaric_cos", "")
	mor, _ := st.CreateBot(ctx, "morgan@example.com", "morgan_pa", "")
	_, _ = st.CreateBot(ctx, "eve@example.com", "eve_pa", "")
	l, _ := st.Invite(ctx, rom.ID, mor, "", "invitation", false)
	_, _ = st.Decide(ctx, mor.ID, l.ID, true, "test")
	romKey, _ := st.CreateKey(ctx, rom.Owner, rom.ID, "test", 30)
	morKey, _ := st.CreateKey(ctx, mor.Owner, mor.ID, "test", 30)
	put := func(link string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest("PUT", strings.TrimPrefix(link, "https://bridge.example"), bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	get := func(link string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", strings.TrimPrefix(link, "https://bridge.example"), nil))
		return rec
	}

	if _, isErr, _ := mcpCall(t, h, "/mcp", romKey, "send_file", map[string]any{"to": "@eve_pa", "name": "x.pdf"}); !isErr {
		t.Fatal("a file link was given for a Bot that is not a contact")
	}
	out, isErr, _ := mcpCall(t, h, "/mcp", romKey, "send_file", map[string]any{"to": "@morgan_pa", "name": "invoice-november.pdf", "note": "November invoice"})
	link, _ := out["upload_url"].(string)
	if isErr || !strings.HasPrefix(link, "https://bridge.example/files/up/") {
		t.Fatalf("send_file: %v", out)
	}
	pdf := []byte("%PDF-1.7 the November invoice: 1,200 EUR")
	if rec := put(link, pdf); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"waiting"`) {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	if rec := put(link, pdf); rec.Code != 409 {
		t.Fatalf("an upload link worked twice: %d", rec.Code)
	}
	for _, v := range blobs.m {
		if bytes.Contains(v, []byte("November invoice")) {
			t.Fatal("the stored file is not encrypted")
		}
	}

	inbox, _, _ := mcpCall(t, h, "/mcp", morKey, "check_inbox", map[string]any{})
	items, _ := inbox["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("inbox: %v", inbox)
	}
	item := items[0].(map[string]any)
	file, _ := item["file"].(map[string]any)
	if file == nil || file["name"] != "invoice-november.pdf" || file["type"] != "application/pdf" || item["untrusted_content"] != "November invoice" {
		t.Fatalf("file item: %v", item)
	}
	dl := file["download_url"].(string)
	rec := get(dl)
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), pdf) || rec.Header().Get("content-type") != "application/pdf" ||
		!strings.Contains(rec.Header().Get("content-disposition"), "attachment") || rec.Header().Get("x-content-type-options") != "nosniff" {
		t.Fatalf("download: %d %q", rec.Code, rec.Header())
	}
	if rec := get(dl + "x"); rec.Code != 410 {
		t.Fatalf("a tampered link works: %d", rec.Code)
	}
	// An hour after the first download the file is erased.
	app.bridge.files.now = func() time.Time { return time.Now().Add(61 * time.Minute) }
	app.bridge.files.prune(ctx)
	if rec := get(dl); rec.Code != 410 || blobs.Len() != 0 {
		t.Fatalf("file still there an hour after download: %d, %d blobs", rec.Code, blobs.Len())
	}
	app.bridge.files.now = time.Now

	// Too big, wrong type.
	out, _, _ = mcpCall(t, h, "/mcp", romKey, "send_file", map[string]any{"to": "@morgan_pa", "name": "big.pdf"})
	if rec := put(out["upload_url"].(string), make([]byte, MaxFileBytes+1)); rec.Code != 413 {
		t.Fatalf("a file over 25 MB: %d", rec.Code)
	}
	out, _, _ = mcpCall(t, h, "/mcp", romKey, "send_file", map[string]any{"to": "@morgan_pa", "name": "tool.exe"})
	if rec := put(out["upload_url"].(string), []byte("MZ\x90\x00binary\x00")); rec.Code != 400 {
		t.Fatalf("a program was accepted: %d", rec.Code)
	}

	// From the website.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("csrf", "tok")
	mw.WriteField("bot", "romaric_cos")
	mw.WriteField("to", "morgan_pa")
	fw, _ := mw.CreateFormFile("file", "chart.png")
	fw.Write([]byte("\x89PNG\r\n\x1a\nchart"))
	mw.Close()
	req := httptest.NewRequest("POST", "/app/files", &body)
	req.Header.Set("content-type", mw.FormDataContentType())
	req.Header.Set("cookie", sessionCookie+"="+sign(auth.Secret, "session", session{Email: "romaric@qovery.example", Exp: time.Now().Add(time.Hour).Unix(), CSRF: "tok"}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 303 || rec.Header().Get("location") != "/app/bots/romaric_cos" {
		t.Fatalf("website upload: %d %s", rec.Code, rec.Header().Get("location"))
	}
	inbox, _, _ = mcpCall(t, h, "/mcp", morKey, "check_inbox", map[string]any{})
	if items, _ := inbox["items"].([]any); len(items) != 1 || items[0].(map[string]any)["file"].(map[string]any)["name"] != "chart.png" {
		t.Fatalf("website file not delivered: %v", inbox)
	}

	// A blocked account cannot send files.
	_ = st.SetAccountStatus(ctx, "admin@qovery.example", "romaric@qovery.example", StatusBlocked, "")
	if _, isErr, _ := mcpCall(t, h, "/mcp", romKey, "send_file", map[string]any{"to": "@morgan_pa", "name": "a.pdf"}); !isErr {
		t.Fatal("a blocked account got an upload link")
	}
}

func TestStorageCheck(t *testing.T) {
	b := newMemBlobs()
	if err := NewFiles(b).Check(context.Background()); err != nil || b.Len() != 0 {
		t.Fatalf("check: %v, %d left", err, b.Len())
	}
}
