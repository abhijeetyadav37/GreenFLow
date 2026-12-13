package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"time"

	_ "github.com/lib/pq"
)

var db *sql.DB
var secret []byte

const iso = "2006-01-02"
const head = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"

var b64 = base64.RawURLEncoding

type Task struct {
	ID       int    `json:"id"`
	Title    string `json:"title"`
	Priority int    `json:"priority"`
	Start    string `json:"start"`
	End      string `json:"end"`
	Done     bool   `json:"done"`
	Link     string `json:"link"`
	Notes    string `json:"notes"`
}

func out(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, m string) { out(w, code, map[string]string{"error": m}) }
func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v) != nil {
		fail(w, 400, "Invalid request")
		return false
	}
	return true
}
func sign(s string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(s))
	return b64.EncodeToString(m.Sum(nil))
}
func token(id int) string {
	p, _ := json.Marshal(map[string]int64{"sub": int64(id), "exp": time.Now().Add(7 * 24 * time.Hour).Unix()})
	s := head + "." + b64.EncodeToString(p)
	return s + "." + sign(s)
}
func auth(f func(http.ResponseWriter, *http.Request, int)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
		if len(p) == 3 && p[0] == head && hmac.Equal([]byte(p[2]), []byte(sign(p[0]+"."+p[1]))) {
			var c struct{ Sub, Exp, W int64 }
			b, _ := b64.DecodeString(p[1])
			if json.Unmarshal(b, &c) == nil && c.Exp > time.Now().Unix() && (c.W == 1) == (r.URL.Path == "/api/widget") {
				f(w, r, int(c.Sub))
				return
			}
		}
		fail(w, 401, "Please log in again")
	}
}
func okLink(l string) bool {
	return l == "" || strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://")
}

// widgetToken gives a one-year token that can only read /api/widget.
func widgetToken(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email, Password string }
	if !read(w, r, &in) {
		return
	}
	var id int
	if err := db.QueryRow(`SELECT id FROM users WHERE email=$1 AND password_hash=crypt($2,password_hash)`, strings.ToLower(strings.TrimSpace(in.Email)), in.Password).Scan(&id); err != nil {
		fail(w, 401, "Wrong email or password")
		return
	}
	p, _ := json.Marshal(map[string]int64{"sub": int64(id), "w": 1, "exp": time.Now().AddDate(1, 0, 0).Unix()})
	s := head + "." + b64.EncodeToString(p)
	out(w, 200, map[string]string{"token": s + "." + sign(s)})
}
func widget(w http.ResponseWriter, r *http.Request, u int) {
	a, b := httptest.NewRecorder(), httptest.NewRecorder()
	list(a, r, u)
	stats(b, r, u)
	if a.Code != 200 || b.Code != 200 {
		fail(w, 500, "Widget data failed")
		return
	}
	var tasks []Task
	var st struct{ Streak int }
	json.Unmarshal(a.Body.Bytes(), &tasks)
	json.Unmarshal(b.Body.Bytes(), &st)
	out(w, 200, map[string]any{"streak": st.Streak, "tasks": tasks})
}
func account(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Email, Password string }
	if !read(w, r, &in) {
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	var id int
	var name string
	var err error
	if r.URL.Path == "/api/register" {
		if in.Name == "" || !strings.Contains(in.Email, "@") || len(in.Password) < 8 || len(in.Password) > 72 {
			fail(w, 400, "Enter a name, a valid email and a password of 8 to 72 characters")
			return
		}
		err = db.QueryRow(`INSERT INTO users(name,email,password_hash) VALUES($1,$2,crypt($3,gen_salt('bf',12))) RETURNING id,name`, in.Name, in.Email, in.Password).Scan(&id, &name)
	} else {
		err = db.QueryRow(`SELECT id,name FROM users WHERE email=$1 AND password_hash=crypt($2,password_hash)`, in.Email, in.Password).Scan(&id, &name)
	}
	if err != nil {
		log.Println("auth:", err)
		fail(w, 401, "Could not sign in. Check your details, or the email is already registered")
		return
	}
	out(w, 200, map[string]string{"token": token(id), "name": name})
}
func list(w http.ResponseWriter, r *http.Request, u int) {
	q := `SELECT t.id,COALESCE(s.title,t.title),t.priority,t.start_date::text,t.end_date::text,COALESCE(s.done,false),t.link,t.notes
	FROM tasks t LEFT JOIN day_state s ON s.task_id=t.id AND s.day=$2::date WHERE t.user_id=$1 AND `
	if r.URL.Query().Get("archived") == "1" {
		q += `t.archived AND $2::date IS NOT NULL`
	} else if r.URL.Query().Get("all") == "1" {
		q += `NOT t.archived AND $2::date IS NOT NULL`
	} else {
		q += `NOT t.archived AND $2::date BETWEEN t.start_date AND t.end_date`
	}
	rows, err := db.Query(q+" ORDER BY t.start_date,t.priority,t.id", u, r.URL.Query().Get("day"))
	if err != nil {
		fail(w, 400, "Could not load tasks")
		return
	}
	defer rows.Close()
	res := []Task{}
	for rows.Next() {
		var t Task
		rows.Scan(&t.ID, &t.Title, &t.Priority, &t.Start, &t.End, &t.Done, &t.Link, &t.Notes)
		res = append(res, t)
	}
	out(w, 200, res)
}
func create(w http.ResponseWriter, r *http.Request, u int) {
	var in []Task
	if !read(w, r, &in) {
		return
	}
	tx, err := db.Begin()
	if err != nil {
		fail(w, 500, "Database unavailable")
		return
	}
	defer tx.Rollback()
	for _, t := range in {
		if t.Priority < 1 || t.Priority > 3 {
			t.Priority = 2
		}
		if strings.TrimSpace(t.Title) == "" {
			fail(w, 400, "Title is required")
			return
		}
		if !okLink(t.Link) {
			t.Link = ""
		}
		if _, err := tx.Exec(`INSERT INTO tasks(user_id,title,priority,start_date,end_date,link,notes) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, u, t.Title, t.Priority, t.Start, t.End, t.Link, t.Notes); err != nil {
			fail(w, 400, "Check the dates")
			return
		}
	}
	if tx.Commit() != nil {
		fail(w, 500, "Save failed")
		return
	}
	out(w, 201, true)
}
func update(w http.ResponseWriter, r *http.Request, u int) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	var in struct {
		Scope, Day     string
		Title          *string
		Done, Archived *bool
		Link, Notes    *string
	}
	if !read(w, r, &in) {
		return
	}
	if in.Title != nil && strings.TrimSpace(*in.Title) == "" {
		fail(w, 400, "Title is required")
		return
	}
	var res sql.Result
	var err error
	switch {
	case in.Archived != nil:
		res, err = db.Exec(`UPDATE tasks SET archived=$3 WHERE id=$1 AND user_id=$2`, id, u, *in.Archived)
	case in.Link != nil || in.Notes != nil:
		if in.Link != nil && !okLink(*in.Link) {
			fail(w, 400, "Links must start with https://")
			return
		}
		res, err = db.Exec(`UPDATE tasks SET link=COALESCE($3,link),notes=COALESCE($4,notes) WHERE id=$1 AND user_id=$2`, id, u, in.Link, in.Notes)
	case in.Scope == "all":
		res, err = db.Exec(`UPDATE tasks SET title=$3 WHERE id=$1 AND user_id=$2`, id, u, in.Title)
	default:
		res, err = db.Exec(`INSERT INTO day_state(task_id,day,title,done) SELECT id,$3::date,$4::text,COALESCE($5::boolean,false) FROM tasks
		WHERE id=$1 AND user_id=$2 AND $3::date BETWEEN start_date AND end_date
		ON CONFLICT(task_id,day) DO UPDATE SET title=COALESCE($4::text,day_state.title),done=COALESCE($5::boolean,day_state.done)`, id, u, in.Day, in.Title, in.Done)
	}
	if err != nil {
		fail(w, 400, "Update failed")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		fail(w, 404, "Task not found")
		return
	}
	out(w, 200, true)
}
func remove(w http.ResponseWriter, r *http.Request, u int) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	if _, err := db.Exec(`DELETE FROM tasks WHERE id=$1 AND user_id=$2 AND archived`, id, u); err != nil {
		fail(w, 500, "Delete failed")
		return
	}
	out(w, 200, true)
}
func stats(w http.ResponseWriter, r *http.Request, u int) {
	today, err := time.Parse(iso, r.URL.Query().Get("day"))
	if err != nil {
		fail(w, 400, "Bad date")
		return
	}
	rows, err := db.Query(`SELECT d::date::text,count(*) FILTER(WHERE s.done),count(*) FROM tasks t
	CROSS JOIN LATERAL generate_series(t.start_date,LEAST(t.end_date,$2::date),interval '1 day') d
	LEFT JOIN day_state s ON s.task_id=t.id AND s.day=d::date
	WHERE t.user_id=$1 AND (NOT t.archived OR s.done) AND d>=$2::date-364 GROUP BY 1`, u, today.Format(iso))
	if err != nil {
		fail(w, 500, "Stats failed")
		return
	}
	defer rows.Close()
	heat := map[string][2]int{}
	total := 0
	for rows.Next() {
		var d string
		var v [2]int
		rows.Scan(&d, &v[0], &v[1])
		heat[d] = v
		total += v[0]
	}
	run, best, cur := 0, 0, 0
	for i := 364; i >= 0; i-- {
		if heat[today.AddDate(0, 0, -i).Format(iso)][0] > 0 {
			run++
		} else if i > 0 {
			run = 0
		}
		best = max(best, run)
	}
	cur = run
	out(w, 200, map[string]any{"heat": heat, "streak": cur, "longest": best, "total": total})
}

type Goal struct {
	Goal, Start, End string
	Hours            float64
	Sundays          bool
}

func rules(g Goal, a, b time.Time) []Task {
	topics := strings.FieldsFunc(strings.ReplaceAll(g.Goal, " and ", ","), func(r rune) bool { return r == ',' || r == '\n' })
	days := []string{}
	for d := a; !d.After(b); d = d.AddDate(0, 0, 1) {
		if g.Sundays || d.Weekday() != time.Sunday {
			days = append(days, d.Format(iso))
		}
	}
	res := []Task{}
	for i, d := range days {
		t := strings.TrimSpace(topics[i*len(topics)/len(days)])
		kind := "Learn and practise: "
		if i%6 == 5 {
			kind = "Revise and self-test: "
		}
		h := strconv.FormatFloat(g.Hours, 'g', -1, 64)
		res = append(res, Task{Title: kind + t + " (" + h + " h)", Priority: 2, Start: d, End: d, Notes: "1. Study the idea of " + t + "\n2. Solve or build one small example\n3. Write down what was hard"})
	}
	return res
}
func gemini(g Goal, a, b time.Time) []Task {
	key, model := os.Getenv("GEMINI_API_KEY"), os.Getenv("GEMINI_MODEL")
	if key == "" || model == "" {
		return nil
	}
	q, _ := json.Marshal(g)
	body, _ := json.Marshal(map[string]any{
		"contents":         []any{map[string]any{"parts": []any{map[string]string{"text": "Make a realistic study plan, one task per working day, with revision days; include Sundays only if Sundays is true. Return only a JSON array of {title,priority(1-3),start,end,notes,link}. notes: short steps. link: an https official documentation home page you are sure exists, else empty string, with start=end in YYYY-MM-DD. Request: " + string(q)}}}},
		"generationConfig": map[string]string{"responseMimeType": "application/json"}})
	req, _ := http.NewRequest("POST", "https://generativelanguage.googleapis.com/v1beta/models/"+model+":generateContent", bytes.NewReader(body))
	req.Header.Set("x-goog-api-key", key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var r struct {
		Candidates []struct {
			Content struct{ Parts []struct{ Text string } }
		}
	}
	var ts []Task
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&r) != nil || len(r.Candidates) == 0 || len(r.Candidates[0].Content.Parts) == 0 {
		return nil
	}
	if json.Unmarshal([]byte(r.Candidates[0].Content.Parts[0].Text), &ts) != nil {
		return nil
	}
	res, seen := []Task{}, map[string]bool{}
	for _, t := range ts {
		d, err := time.Parse(iso, t.Start)
		if err == nil && !d.Before(a) && !d.After(b) && strings.TrimSpace(t.Title) != "" && !seen[t.Title+t.Start] {
			seen[t.Title+t.Start] = true
			t.End = t.Start
			res = append(res, t)
		}
	}
	return res
}
func plan(w http.ResponseWriter, r *http.Request, u int) {
	var g Goal
	if !read(w, r, &g) {
		return
	}
	a, e1 := time.Parse(iso, g.Start)
	b, e2 := time.Parse(iso, g.End)
	if e1 != nil || e2 != nil || b.Before(a) || b.Sub(a) > 190*24*time.Hour || len(strings.Trim(g.Goal, " ,\n")) == 0 || g.Hours <= 0 || g.Hours > 12 {
		fail(w, 400, "Enter a goal, a range of up to six months and 0 to 12 hours a day")
		return
	}
	source, ts := "Gemini", gemini(g, a, b)
	if len(ts) == 0 {
		source, ts = "built-in planner", rules(g, a, b)
	}
	out(w, 200, map[string]any{"source": source, "tasks": ts})
}
func main() {
	secret = []byte(os.Getenv("JWT_SECRET"))
	if len(secret) < 24 {
		log.Fatal("Set JWT_SECRET to at least 24 characters")
	}
	var err error
	if db, err = sql.Open("postgres", os.Getenv("DATABASE_URL")); err != nil || db.Ping() != nil {
		log.Fatal("Cannot connect to PostgreSQL; check DATABASE_URL")
	}
	if _, err := db.Exec(`ALTER TABLE tasks ADD COLUMN IF NOT EXISTS link TEXT NOT NULL DEFAULT '', ADD COLUMN IF NOT EXISTS notes TEXT NOT NULL DEFAULT ''`); err != nil {
		log.Fatal("migration: ", err)
	}
	m := http.NewServeMux()
	m.HandleFunc("POST /api/register", account)
	m.HandleFunc("POST /api/login", account)
	m.HandleFunc("GET /api/tasks", auth(list))
	m.HandleFunc("POST /api/tasks", auth(create))
	m.HandleFunc("PUT /api/tasks/{id}", auth(update))
	m.HandleFunc("DELETE /api/tasks/{id}", auth(remove))
	m.HandleFunc("POST /api/widget-token", widgetToken)
	m.HandleFunc("GET /api/widget", auth(widget))
	m.HandleFunc("GET /api/stats", auth(stats))
	m.HandleFunc("POST /api/plan", auth(plan))
	m.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { out(w, 200, db.Ping() == nil) })
	dir := os.Getenv("STATIC_DIR")
	if dir == "" {
		dir = "../frontend"
	}
	m.Handle("/", http.FileServer(http.Dir(dir)))
	log.Println("GreenFlow on http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", m))
}
