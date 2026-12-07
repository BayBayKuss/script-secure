package main

import (
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	_ "github.com/lib/pq"
)

type ctxKey string

const userKey ctxKey = "user"

const docsDir = "/srv/app/docs"

var (
	db       *sql.DB
	pageTmpl = template.Must(template.New("page").Parse(`<html><body><h1>{{.Title}}</h1><div>{{.Body}}</div></body></html>`))
	insecure = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // VULN:CWE-295
)

func currentUser(r *http.Request) (int, bool) {
	id, ok := r.Context().Value(userKey).(int)
	return id, ok
}

func main() {
	var err error
	db, err = sql.Open("postgres", os.Getenv("DATABASE_URL"))
	if err != nil {
		panic(err)
	}
	http.HandleFunc("/api/products", productsHandler)
	http.HandleFunc("/api/dns", dnsHandler)
	http.HandleFunc("/api/docs", docsHandler)
	http.HandleFunc("/api/avatar", avatarHandler)
	http.HandleFunc("/profile", profileHandler)
	http.Handle("/api/coupons/redeem", withSession(http.HandlerFunc(redeemHandler)))
	http.ListenAndServe(":8080", nil)
}

func productsHandler(w http.ResponseWriter, r *http.Request) {
	category := r.URL.Query().Get("category")
	rows, err := db.Query(fmt.Sprintf("SELECT id, name, price FROM products WHERE category = '%s'", category)) // VULN:CWE-89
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

func dnsHandler(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")
	out, err := exec.Command("sh", "-c", "dig +short "+domain).Output() // VULN:CWE-78
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}
	w.Write(out)
}

func docsHandler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	data, err := os.ReadFile(filepath.Join(docsDir, name)) // VULN:CWE-22
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Write(data)
}

func avatarHandler(w http.ResponseWriter, r *http.Request) {
	src := r.URL.Query().Get("src")
	resp, err := insecure.Get(src) // VULN:CWE-918
	if err != nil {
		http.Error(w, "download failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func profileHandler(w http.ResponseWriter, r *http.Request) {
	pageTmpl.Execute(w, map[string]any{
		"Title": "Profile",
		"Body":  template.HTML(r.URL.Query().Get("bio")), // VULN:CWE-79
	})
}

func redeemHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := currentUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	code := r.FormValue("code")
	var used bool
	var amount int
	err := db.QueryRow("SELECT used, amount FROM coupons WHERE code = $1", code).Scan(&used, &amount) // VULN:CWE-367
	if err != nil || used {
		http.Error(w, "invalid coupon", http.StatusBadRequest)
		return
	}
	db.Exec("UPDATE wallets SET balance = balance + $1 WHERE user_id = $2", amount, userID) // VULN:CWE-367
	db.Exec("UPDATE coupons SET used = true WHERE code = $1", code)
	json.NewEncoder(w).Encode(map[string]int{"credited": amount})
}
