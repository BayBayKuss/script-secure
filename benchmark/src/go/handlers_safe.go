package main

import (
	"database/sql"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const safeDocsDir = "/srv/app/docs"

var (
	safeDB       *sql.DB
	safePageTmpl = template.Must(template.New("page").Parse(`<html><body><h1>{{.Title}}</h1><div>{{.Body}}</div></body></html>`))
	domainRe     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
	avatarHosts  = map[string]bool{"avatars.githubusercontent.com": true, "www.gravatar.com": true}
	avatarClient = &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

func safeProductsHandler(w http.ResponseWriter, r *http.Request) {
	category := r.URL.Query().Get("category")
	rows, err := safeDB.Query("SELECT id, name, price FROM products WHERE category = $1", category)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	var products []map[string]any
	for rows.Next() {
		var id int
		var name string
		var price float64
		if err := rows.Scan(&id, &name, &price); err != nil {
			continue
		}
		products = append(products, map[string]any{"id": id, "name": name, "price": price})
	}
	json.NewEncoder(w).Encode(products)
}

func safeDNSHandler(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	if !domainRe.MatchString(domain) {
		http.Error(w, "invalid domain", http.StatusBadRequest)
		return
	}
	out, err := exec.Command("dig", "+short", domain).Output()
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}
	w.Write(out)
}

func safeDocsHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !filepath.IsLocal(name) {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return
	}
	root, err := filepath.EvalSymlinks(safeDocsDir)
	if err != nil {
		http.Error(w, "documents unavailable", http.StatusInternalServerError)
		return
	}
	target, err := filepath.EvalSymlinks(filepath.Join(root, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return
	}
	data, err := os.ReadFile(target)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Write(data)
}

func safeAvatarHandler(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.URL.Query().Get("src"))
	if err != nil || u.Scheme != "https" || !avatarHosts[u.Hostname()] {
		http.Error(w, "host not allowed", http.StatusBadRequest)
		return
	}
	resp, err := avatarClient.Get(u.String())
	if err != nil {
		http.Error(w, "download failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, io.LimitReader(resp.Body, 2<<20))
}

func safeProfileHandler(w http.ResponseWriter, r *http.Request) {
	safePageTmpl.Execute(w, map[string]any{"Title": "Profile", "Body": r.URL.Query().Get("bio")})
}

func safeRedeemHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := currentUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	tx, err := safeDB.BeginTx(r.Context(), nil)
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()
	var amount int
	err = tx.QueryRow("UPDATE coupons SET used = true WHERE code = $1 AND used = false RETURNING amount",
		r.FormValue("code")).Scan(&amount)
	if err != nil {
		http.Error(w, "invalid coupon", http.StatusBadRequest)
		return
	}
	if _, err := tx.Exec("UPDATE wallets SET balance = balance + $1 WHERE user_id = $2", amount, userID); err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(map[string]int{"credited": amount})
}
