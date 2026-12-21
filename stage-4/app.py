"""HTTP layer for the Exposure Stage 4 service.

Standard library only (no runtime dependency installation needed), one thread
per connection, and one global lock around every request so concurrent callers
always observe a consistent snapshot.

Request checks follow the fixed order of §4: token, what the caller may do,
the ids in the path, the body, a repeated idempotency key, stale_time, then
the state the request needs.
"""

import json
import os
import re
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from domain import LATE_SCAN_WINDOW, World, TEAM_PREFIX
from storage import Storage
from validation import (
    ECOSYSTEMS,
    ID_RE,
    ApiError,
    fail,
    require_ecosystem,
    require_id,
    require_int,
    require_list,
    require_object,
    require_package,
    require_ranges,
    require_requirements,
    require_version,
    require_windows,
    canonical_json,
    json_bytes,
    parse_version,
    validate_export_doc,
)


# ----------------------------------------------------------------------
# authentication helpers
# ----------------------------------------------------------------------
def identity_of_team(team_id):
    return TEAM_PREFIX + team_id


def team_of_identity(identity):
    if identity.startswith(TEAM_PREFIX):
        return identity[len(TEAM_PREFIX):]
    return None


def require_role(identity, role):
    if identity != role:
        raise ApiError(403, "forbidden", "caller may not make this call")


def require_team_or_ops(identity):
    """Return the caller's team id, or None for ops; refuse others."""
    if identity == "ops":
        return None
    team = team_of_identity(identity)
    if team is not None:
        return team
    raise ApiError(403, "forbidden", "caller may not make this call")


# ----------------------------------------------------------------------
# body parsing / validation
# ----------------------------------------------------------------------
def read_json(handler, limit=256 * 1024 * 1024):
    raw = handler.raw_body
    if raw is None:
        raise ApiError(422, "validation_failed", "missing request body")
    if len(raw) > limit:
        raise ApiError(422, "validation_failed", "request body too large")
    if not raw.strip():
        raise ApiError(422, "validation_failed", "missing request body")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ApiError(422, "validation_failed", "malformed JSON body")


def require_path_id(value, field):
    """A malformed or unknown id in a path is 404 not_found (§4)."""
    if not ID_RE.match(value):
        raise ApiError(404, "not_found", "unknown %s" % field)
    return value


def advisory_payload(advisory_id, ecosystem, package, ranges, severity,
                     likelihood, published_day, exploited_day=None,
                     amended_day=None, withdrawn_day=None):
    """The advisory record as every advisory response shows it."""
    return {
        "advisory_id": advisory_id,
        "ecosystem": ecosystem,
        "package": package,
        "ranges": [
            {"introduced": r["introduced"], "fixed": r["fixed"]}
            for r in ranges
        ],
        "severity": severity,
        "likelihood": likelihood,
        "published_day": published_day,
        "exploited_day": exploited_day,
        "amended_day": amended_day,
        "withdrawn_day": withdrawn_day,
    }


def require_day(body, field="day"):
    if field not in body:
        fail("missing %r" % field)
    return require_int(body[field], field, 0)


def idempotency_key(handler):
    values = handler.headers.get_all("Idempotency-Key")
    if not values:
        fail("missing Idempotency-Key header")
    if len(values) > 1:
        fail("Idempotency-Key must be sent once")
    key = values[0]
    if not (1 <= len(key) <= 200):
        fail("Idempotency-Key must be 1 to 200 characters")
    return key


# ----------------------------------------------------------------------
# reset documents
# ----------------------------------------------------------------------
def validate_reset(body):
    require_object(
        body,
        "body",
        ("teams", "deployments", "feed_token", "scanner_token", "ops_token"),
        ("teams", "deployments", "feed_token", "scanner_token", "ops_token"),
    )
    teams_list = require_list(body["teams"], "teams")
    tokens = set()
    teams = []
    team_ids = set()
    for item in teams_list:
        require_object(item, "team", ("team_id", "token"), ("team_id", "token"))
        team_id = require_id(item["team_id"], "team_id")
        token = item["token"]
        if not isinstance(token, str) or token == "":
            fail("team token must be a non-empty string")
        if team_id in team_ids:
            fail("team_id values must be unique")
        if token in tokens:
            fail("tokens must be unique")
        team_ids.add(team_id)
        tokens.add(token)
        teams.append((team_id, token))
    deployments_list = require_list(body["deployments"], "deployments")
    deployments = {}
    for item in deployments_list:
        require_object(
            item,
            "deployment",
            ("deployment_id", "team_id", "criticality", "windows"),
            ("deployment_id", "team_id", "criticality", "windows"),
        )
        dep_id = require_id(item["deployment_id"], "deployment_id")
        if dep_id in deployments:
            fail("deployment_id values must be unique")
        team_id = require_id(item["team_id"], "team_id")
        if team_id not in team_ids:
            fail("deployment team_id must be a listed team")
        criticality = require_int(item["criticality"], "criticality", 1, 5)
        windows = require_windows(item["windows"])
        deployments[dep_id] = {
            "team_id": team_id,
            "criticality": criticality,
            "windows": windows,
        }
    extra = []
    for field in ("feed_token", "scanner_token", "ops_token"):
        value = body[field]
        if not isinstance(value, str) or value == "":
            fail("%s must be a non-empty string" % field)
        if value in tokens:
            fail("tokens must be unique")
        tokens.add(value)
        extra.append(value)
    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": extra[0],
        "scanner_token": extra[1],
        "ops_token": extra[2],
    }


SCAN_ITEM_KEYS = ("ecosystem", "package", "version")


# ----------------------------------------------------------------------
# dashboard page: served by this service, nothing loaded from elsewhere
# ----------------------------------------------------------------------
DASHBOARD_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 15px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif;
         margin: 0; padding: 24px; }
  h1 { font-size: 20px; margin: 0 0 16px; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: end;
              margin-bottom: 16px; }
  label { display: flex; flex-direction: column; gap: 4px; font-size: 12px;
          text-transform: uppercase; letter-spacing: .04em; opacity: .8; }
  input, select, button { font: inherit; padding: 6px 8px; border-radius: 6px;
                          border: 1px solid #8888; background: transparent;
                          color: inherit; }
  button { cursor: pointer; }
  button:disabled { opacity: .45; cursor: default; }
  #notice { margin-bottom: 16px; }
  [data-testid="dashboard-error"] { padding: 10px 12px; border-radius: 6px;
      border: 1px solid #c33; color: #c33; font-weight: 600; }
  .summary { display: flex; flex-wrap: wrap; gap: 24px; margin-bottom: 16px; }
  .summary div { display: flex; flex-direction: column; }
  .summary span { font-size: 12px; text-transform: uppercase; opacity: .7;
                  letter-spacing: .04em; }
  .summary b { font-size: 20px; font-variant-numeric: tabular-nums; }
  ul[data-testid="exposures"] { list-style: none; margin: 0; padding: 0; }
  ul[data-testid="exposures"] > li { display: grid;
      grid-template-columns: 12em 8em 6em 6em; gap: 10px;
      padding: 7px 6px; border-bottom: 1px solid #8883;
      font-variant-numeric: tabular-nums; }
  ul[data-testid="exposures"] > li > span:first-child { font-weight: 600; }
  .state-open { color: #2a7; }
  .state-overdue { color: #c93; }
  .state-exploited { color: #c33; font-weight: 700; }
</style>
</head>
<body>
<h1>Exposure dashboard</h1>
<div class="controls">
  <label>Ops token
    <input data-testid="dashboard-token" id="dash-token" type="text"
           autocomplete="off" spellcheck="false" size="28">
  </label>
  <button data-testid="dashboard-open" id="dash-open" type="button">Open</button>
  <button data-testid="dashboard-refresh" id="dash-refresh" type="button"
          disabled>Refresh</button>
</div>
<div id="notice"></div>
<div id="fleet"></div>
<script>
(function () {
  "use strict";
  var tokenInput = document.getElementById("dash-token");
  var openButton = document.getElementById("dash-open");
  var refreshButton = document.getElementById("dash-refresh");
  var notice = document.getElementById("notice");
  var fleet = document.getElementById("fleet");
  var ECOSYSTEMS = ["plain", "wren", "heron", "crane"];

  function clear(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  function cell(tag, testid, text, className) {
    var node = document.createElement(tag);
    if (testid) { node.setAttribute("data-testid", testid); }
    node.textContent = String(text);
    if (className) { node.className = className; }
    return node;
  }

  function showError(message) {
    clear(fleet);
    clear(notice);
    var box = document.createElement("div");
    box.setAttribute("data-testid", "dashboard-error");
    box.textContent = message;
    notice.appendChild(box);
    refreshButton.disabled = true;
  }

  function clearError() { clear(notice); }

  function getJson(url, token) {
    return fetch(url, {
      headers: { "Authorization": "Bearer " + token },
      cache: "no-store"
    }).then(function (response) {
      return response.json().then(function (body) {
        return { status: response.status, body: body };
      }, function () {
        return { status: response.status, body: null };
      });
    });
  }

  function errorMessage(body) {
    if (body && body.error && body.error.message) {
      return String(body.error.message);
    }
    return "the request was refused";
  }

  function row(item) {
    var base = "exposure-" + item.deployment_id + "/" + item.advisory_id;
    var li = document.createElement("li");
    li.setAttribute("data-testid", base);
    li.appendChild(cell("span", base + "-package",
                        item.ecosystem + " " + item.package));
    li.appendChild(cell("span", base + "-version", item.version));
    li.appendChild(cell("span", base + "-due", item.fix_by));
    var state = item.exploited ? "exploited"
              : (item.overdue ? "overdue" : "open");
    li.appendChild(cell("span", base + "-state", state, "state-" + state));
    return li;
  }

  function loadExposures(token, ecosystem, list) {
    var url = "/exposures?limit=50";
    if (ecosystem) {
      url += "&ecosystem=" + encodeURIComponent(ecosystem);
    }
    return getJson(url, token).then(function (result) {
      if (result.status !== 200 || !result.body) {
        throw new Error(errorMessage(result.body));
      }
      clear(list);
      var items = result.body.exposures || [];
      var shown = items.slice(0, 50);
      for (var i = 0; i < shown.length; i += 1) {
        list.appendChild(row(shown[i]));
      }
    });
  }

  function summaryBox(summary) {
    var box = document.createElement("div");
    box.className = "summary";
    var fields = [
      ["summary-day", "Day", summary.day],
      ["summary-open-exposures", "Open", summary.open_exposures],
      ["summary-overdue", "Overdue", summary.overdue],
      ["summary-exploited-open", "Exploited", summary.exploited_open],
      ["summary-risk", "Risk", summary.risk]
    ];
    for (var i = 0; i < fields.length; i += 1) {
      var item = document.createElement("div");
      item.appendChild(cell("span", null, fields[i][1]));
      item.appendChild(cell("b", fields[i][0], fields[i][2]));
      box.appendChild(item);
    }
    return box;
  }

  function ecosystemPicker(keep) {
    var picker = document.createElement("label");
    picker.appendChild(document.createTextNode("Ecosystem"));
    var select = document.createElement("select");
    select.setAttribute("data-testid", "exposures-ecosystem");
    var options = [["", "every ecosystem"]];
    for (var k = 0; k < ECOSYSTEMS.length; k += 1) {
      options.push([ECOSYSTEMS[k], ECOSYSTEMS[k]]);
    }
    for (var j = 0; j < options.length; j += 1) {
      var option = document.createElement("option");
      option.value = options[j][0];
      option.textContent = options[j][1];
      select.appendChild(option);
    }
    select.value = keep || "";
    picker.appendChild(select);
    return picker;
  }

  function render(summary, token, ecosystem) {
    clear(fleet);
    clearError();
    fleet.appendChild(summaryBox(summary));
    var picker = ecosystemPicker(ecosystem);
    fleet.appendChild(picker);
    var list = document.createElement("ul");
    list.setAttribute("data-testid", "exposures");
    fleet.appendChild(list);
    var select = picker.firstChild ? picker.querySelector("select") : null;
    if (select) {
      select.addEventListener("change", function () {
        loadExposures(token, select.value, list).then(null, function (err) {
          showError(err && err.message ? err.message
                                       : "the fleet could not be read");
        });
      });
    }
    return loadExposures(token, select ? select.value : "", list).then(
      function () { refreshButton.disabled = false; }
    );
  }

  function load(token, ecosystem) {
    getJson("/summary", token).then(function (result) {
      if (result.status !== 200 || !result.body
          || typeof result.body.day !== "number") {
        showError(errorMessage(result.body));
        return;
      }
      render(result.body, token, ecosystem).then(null, function (err) {
        showError(err && err.message ? err.message
                                     : "the fleet could not be read");
      });
    }, function () {
      showError("the service could not be reached");
    });
  }

  function open() {
    var token = tokenInput.value.trim();
    if (!token) {
      showError("enter the ops token");
      return;
    }
    load(token, "");
  }

  function refresh() {
    var token = tokenInput.value.trim();
    var select = document.querySelector('[data-testid="exposures-ecosystem"]');
    if (!token) {
      showError("enter the ops token");
      return;
    }
    load(token, select ? select.value : "");
  }

  openButton.addEventListener("click", open);
  refreshButton.addEventListener("click", refresh);
  tokenInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter") { open(); }
  });
}());
</script>
</body>
</html>
"""


# ----------------------------------------------------------------------
# request handler
# ----------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Exposure/4.0"

    # access logs would be noise under load and can slow responses
    def log_message(self, fmt, *args):
        return

    def _read_body(self):
        """Read the request body exactly once, before routing decisions."""
        length = self.headers.get("Content-Length")
        if length is None:
            self.raw_body = b""
            return
        try:
            size = int(length)
        except (TypeError, ValueError):
            raise ApiError(422, "validation_failed", "invalid Content-Length")
        if size < 0:
            raise ApiError(422, "validation_failed", "invalid Content-Length")
        self.raw_body = self.rfile.read(size) if size else b""

    # Routing records the response; only _flush writes it to the socket, and
    # that always happens after the state lock has been released, so a slow
    # client can never hold up the other in-flight requests.
    def _send(self, status, payload=None, extra_headers=None):
        self._response = (status, payload, extra_headers)

    def _flush(self):
        response = self._response
        if response is None:
            return
        self._response = None
        status, payload, extra_headers = response
        if payload is None:
            body = b""
        elif isinstance(payload, bytes):
            body = payload
        else:
            body = json_bytes(payload)
        self.send_response(status)
        headers = dict(extra_headers or {})
        if payload is not None and "Content-Type" not in headers:
            headers["Content-Type"] = "application/json"
        if status != 204:
            headers["Content-Length"] = str(len(body))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _dispatch(self, method):
        self._response = None
        try:
            self._route_request(method)
        except ApiError as err:
            self._send(err.status, err.payload())
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
            return
        except Exception:  # pragma: no cover - defensive
            self._response = None
            self._send(500, ApiError(
                500, "internal_error", "internal server error"
            ).payload())
        try:
            self._flush()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _route_request(self, method):
        self.raw_body = None
        parsed = urlparse(self.path)
        path = parsed.path
        if len(path) > 1 and path.endswith("/"):
            path = path.rstrip("/") or "/"
        query = parse_qs(parsed.query, keep_blank_values=True)
        if method == "GET" and path == "/health":
            self._send(200, {"status": "ok"})
            return
        # Always consume the body first so keep-alive stays in sync.
        self._read_body()
        with self.server.app.lock:
            self._route(method, path, query)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_DELETE(self):
        self._dispatch("DELETE")

    # ------------------------------------------------------------------
    # routing
    # ------------------------------------------------------------------
    def _route(self, method, path, query):
        app = self.server.app

        if method == "GET" and path == "/health":
            self._send(200, {"status": "ok"})
            return

        if path == "/dashboard":
            if method != "GET":
                raise ApiError(404, "not_found", "no such endpoint")
            self._send(200, DASHBOARD_PAGE.encode("utf-8"), {
                "Content-Type": "text/html; charset=utf-8"
            })
            return

        if path == "/_test/export":
            if method != "GET":
                raise ApiError(404, "not_found", "no such endpoint")
            self._send(200, app.world.export_doc())
            return

        if path == "/_test/import":
            if method != "POST":
                raise ApiError(404, "not_found", "no such endpoint")
            doc = validate_export_doc(read_json(self))
            app.world.import_state(doc)
            self._send(204)
            return

        if path == "/_test/reset":
            if method != "POST":
                raise ApiError(404, "not_found", "no such endpoint")
            spec = validate_reset(read_json(self))
            app.world.reset(
                spec["teams"], spec["deployments"],
                spec["feed_token"], spec["scanner_token"], spec["ops_token"],
            )
            self._send(204)
            return

        # 1. token
        identity = app.caller_for(self._bearer_token())

        # match route and check role before reading any body
        if method == "POST" and path == "/tokens":
            require_role(identity, "ops")
            return self._endpoint(
                identity, path,
                lambda body: self._validate_token_body(body),
                lambda spec: self._op_tokens(identity, spec),
            )

        if method == "POST" and path == "/releases":
            require_role(identity, "feed")
            return self._endpoint(
                identity, path,
                lambda body: self._validate_release(body),
                lambda spec: self._op_release(identity, spec),
            )

        if method == "POST" and path == "/yanks":
            require_role(identity, "feed")
            return self._endpoint(
                identity, path,
                lambda body: self._validate_yank(body),
                lambda spec: self._op_yank(identity, spec),
            )

        if method == "POST" and path == "/freezes":
            require_team_or_ops(identity)
            return self._endpoint(
                identity, path,
                lambda body: self._validate_freeze(body),
                lambda spec: self._op_freeze(identity, spec),
            )

        if method == "POST" and path == "/advisories":
            require_role(identity, "feed")
            return self._endpoint(
                identity, path,
                lambda body: self._validate_advisory(body),
                lambda spec: self._op_advisory(identity, spec),
            )

        m = re.match(r"^/advisories/([^/]+)/(amendments|withdrawal)\Z", path)
        if m and method == "POST":
            require_role(identity, "feed")
            adv_id = require_path_id(m.group(1), "advisory")
            kind = m.group(2)
            if adv_id not in app.world.advisories:
                raise ApiError(404, "not_found", "unknown advisory")
            advisory = app.world.advisories[adv_id]
            if kind == "amendments":
                return self._endpoint(
                    identity, path,
                    lambda body: self._validate_amendment(body, advisory),
                    lambda spec: self._op_amendment(identity, adv_id, spec),
                )
            return self._endpoint(
                identity, path,
                lambda body: self._validate_day_only(body),
                lambda spec: self._op_withdrawal(identity, adv_id, spec),
            )

        m = re.match(r"^/advisories/([^/]+)/exploited\Z", path)
        if m and method == "POST":
            require_role(identity, "feed")
            adv_id = require_path_id(m.group(1), "advisory")
            if adv_id not in app.world.advisories:
                raise ApiError(404, "not_found", "unknown advisory")
            return self._endpoint(
                identity, path,
                lambda body: self._validate_exploited(body),
                lambda spec: self._op_exploited(identity, adv_id, spec),
            )

        if method == "POST" and path == "/acceptances":
            require_team_or_ops(identity)
            return self._endpoint(
                identity, path,
                lambda body: self._validate_acceptance(body),
                lambda spec: self._op_acceptance(identity, spec),
            )

        m = re.match(r"^/advisories/([^/]+)\Z", path)
        if m and method == "GET":
            require_role(identity, "ops")
            adv_id = require_path_id(m.group(1), "advisory")
            if adv_id not in app.world.advisories:
                raise ApiError(404, "not_found", "unknown advisory")
            self._send(200, {"advisory": app.world.advisory_view(adv_id)})
            return

        m = re.match(r"^/deployments/([^/]+)/scans\Z", path)
        if m and method == "POST":
            require_role(identity, "scanner")
            dep_id = require_path_id(m.group(1), "deployment")
            if dep_id not in app.world.deployments:
                raise ApiError(404, "not_found", "unknown deployment")
            return self._endpoint(
                identity, path,
                lambda body: self._validate_scan(body),
                lambda spec: self._op_scan(identity, dep_id, spec),
            )

        m = re.match(r"^/deployments/([^/]+)/changes\Z", path)
        if m and method == "POST":
            require_role(identity, "ops")
            dep_id = require_path_id(m.group(1), "deployment")
            if dep_id not in app.world.deployments:
                raise ApiError(404, "not_found", "unknown deployment")
            return self._endpoint(
                identity, path,
                lambda body: self._validate_change(body),
                lambda spec: self._op_change(identity, dep_id, spec),
            )

        m = re.match(r"^/deployments/([^/]+)\Z", path)
        if m and method == "GET":
            team = require_team_or_ops(identity)
            dep_id = require_path_id(m.group(1), "deployment")
            if dep_id not in app.world.deployments:
                raise ApiError(404, "not_found", "unknown deployment")
            if team is not None and (
                app.world.deployments[dep_id]["team_id"] != team
            ):
                raise ApiError(404, "not_found", "unknown deployment")
            self._send(
                200, {"deployment": app.world.deployment_view(
                    dep_id, as_of=self._as_of(query))}
            )
            return

        if method == "GET" and path == "/exposures":
            self._exposures(identity, query)
            return

        if method == "POST" and path == "/plans":
            require_role(identity, "ops")
            return self._endpoint(
                identity, path,
                lambda body: self._validate_plan(body),
                lambda spec: self._op_plan(identity, spec),
            )

        if method == "GET" and path == "/summary":
            require_role(identity, "ops")
            as_of = self._as_of(query)
            known = self._known(query, as_of)
            self._send(200, app.world.summary(as_of=as_of, known=known))
            return

        raise ApiError(404, "not_found", "no such endpoint")

    def _as_of(self, query):
        """Parse the optional ``as_of`` view day from a GET query string."""
        if "as_of" not in query:
            return None
        raw = query["as_of"]
        if len(raw) != 1:
            fail("as_of must be given once")
        text = raw[0]
        if not re.match(r"^(0|[1-9][0-9]*)\Z", text):
            fail("as_of must be an integer")
        day = int(text)
        world = self.server.app.world
        if day < world.as_of_floor:
            fail("as_of must not be earlier than the imported day")
        if day > world.highest_day:
            fail("as_of must not be newer than the highest day")
        return day

    def _known(self, query, as_of):
        """Parse the optional ``known`` day, checked after ``as_of`` (§Late)."""
        if "known" not in query:
            return None
        raw = query["known"]
        if len(raw) != 1:
            fail("known must be given once")
        text = raw[0]
        if not re.match(r"^(0|[1-9][0-9]*)\Z", text):
            fail("known must be an integer")
        if as_of is None:
            fail("known needs as_of")
        known = int(text)
        world = self.server.app.world
        lowest = as_of if as_of > world.known_floor else world.known_floor
        if known < lowest:
            fail("known must not be earlier than as_of")
        if known > world.highest_day:
            fail("known must not be newer than the highest day")
        return known

    def _bearer_token(self):
        auth = self.headers.get("Authorization")
        if not auth:
            return None
        parts = auth.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return ""
        return parts[1].strip()

    # ------------------------------------------------------------------
    # generic idempotent POST endpoint
    # ------------------------------------------------------------------
    def _endpoint(self, identity, path, validate, action):
        """Read+validate the body, then run one idempotent operation."""
        body = read_json(self)
        spec = validate(body)
        raw_body = canonical_json(body)
        key = idempotency_key(self)
        self._idempotent(identity, key, path, raw_body, spec, action)

    def _idempotent(self, identity, key, path, raw_body, spec, action):
        app = self.server.app
        world = app.world
        existing = world.idem.get((identity, key))
        if existing is not None:
            if existing["path"] != path or existing["body"] != raw_body:
                raise ApiError(
                    409, "idempotency_key_reuse",
                    "the key was already used with a different request",
                )
            self._send(existing["status"], existing["response"])
            return
        try:
            status, payload, events = action(spec)
        except ApiError as err:
            # First response refused: remember it for retries (§12).
            world.record_idem(
                {
                    "caller": identity, "key": key, "path": path,
                    "body": raw_body, "status": err.status,
                    "response": err.payload(),
                }
            )
            raise
        record = {
            "caller": identity, "key": key, "path": path,
            "body": raw_body, "status": status, "response": payload,
        }
        world.commit(events, record)
        self._send(status, payload)

    # ------------------------------------------------------------------
    # body validators
    # ------------------------------------------------------------------
    def _validate_token_body(self, body):
        require_object(
            body, "body",
            ("team_id", "token", "day", "role", "feed", "scanner"),
            ("token", "day"),
        )
        token = body["token"]
        if not isinstance(token, str) or token == "":
            fail("token must be a non-empty string")
        day = require_day(body)
        team_id = None
        if "team_id" in body:
            team_id = require_id(body["team_id"], "team_id")
        selectors = [
            name for name in ("role", "feed", "scanner") if name in body
        ]
        if len(selectors) > 1:
            fail("body names more than one of role, feed and scanner")
        if not selectors:
            if team_id is None:
                fail("body must name a token target")
            return {"team_id": team_id, "token": token, "day": day,
                    "target": "team"}
        name = selectors[0]
        if name == "role":
            role = body["role"]
            if role not in ("feed", "scanner", "team"):
                fail("role must be feed, scanner or team")
            target = role
        else:
            if body[name] is not True:
                fail("%s must be true" % name)
            target = name
        if target == "team":
            if team_id is None:
                fail("a team token needs team_id")
        elif team_id is not None:
            fail("body names both team_id and a feed or scanner role")
        return {"team_id": team_id, "token": token, "day": day,
                "target": target}

    def _validate_release(self, body):
        require_object(
            body, "body", ("ecosystem", "package", "version", "day",
                           "requires"),
            ("package", "version", "day"),
        )
        ecosystem = require_ecosystem(body)
        package = require_package(body["package"])
        requires = require_requirements(
            body.get("requires", []), "requires", ecosystem, package
        )
        return {
            "ecosystem": ecosystem,
            "package": package,
            "version": require_version(body["version"], "version", ecosystem),
            "day": require_day(body),
            "requires": requires,
        }

    def _validate_yank(self, body):
        require_object(
            body, "body", ("ecosystem", "package", "version", "day"),
            ("package", "version", "day"),
        )
        ecosystem = require_ecosystem(body)
        return {
            "ecosystem": ecosystem,
            "package": require_package(body["package"]),
            "version": require_version(body["version"], "version", ecosystem),
            "day": require_day(body),
        }

    def _validate_freeze(self, body):
        require_object(
            body, "body", ("deployment_id", "from", "until", "day"),
            ("deployment_id", "from", "until", "day"),
        )
        day = require_day(body)
        start = require_int(body["from"], "from", 0)
        end = require_int(body["until"], "until", 0)
        if start < day:
            fail("from must not be earlier than day")
        if end < start:
            fail("until must not be earlier than from")
        return {
            "deployment_id": require_id(
                body["deployment_id"], "deployment_id"),
            "from": start,
            "until": end,
            "day": day,
        }

    def _validate_advisory(self, body):
        require_object(
            body, "body",
            ("advisory_id", "ecosystem", "package", "ranges", "severity",
             "likelihood", "day"),
            ("advisory_id", "package", "ranges", "severity", "likelihood",
             "day"),
        )
        ecosystem = require_ecosystem(body)
        return {
            "advisory_id": require_id(body["advisory_id"], "advisory_id"),
            "ecosystem": ecosystem,
            "package": require_package(body["package"]),
            "ranges": require_ranges(body["ranges"], "ranges", ecosystem),
            "severity": require_int(body["severity"], "severity", 0, 100),
            "likelihood": require_int(body["likelihood"], "likelihood", 0,
                                      1000),
            "day": require_day(body),
        }

    def _validate_day_only(self, body):
        require_object(body, "body", ("day",), ("day",))
        return {"day": require_day(body)}

    def _validate_exploited(self, body):
        require_object(body, "body", ("day", "since"), ("day",))
        day = require_day(body)
        since = None
        if "since" in body:
            since = require_int(body["since"], "since", 0, day)
        return {"day": day, "since": since}

    def _validate_amendment(self, body, advisory):
        require_object(
            body, "body", ("day", "ranges", "severity"), ("day",)
        )
        spec = {"day": require_day(body), "ranges": None, "severity": None}
        if "ranges" not in body and "severity" not in body:
            fail("an amendment needs ranges, severity or both")
        if "ranges" in body:
            spec["ranges"] = require_ranges(
                body["ranges"], "ranges", advisory["ecosystem"]
            )
        if "severity" in body:
            spec["severity"] = require_int(
                body["severity"], "severity", 0, 100
            )
        return spec

    def _validate_acceptance(self, body):
        require_object(
            body, "body", ("deployment_id", "advisory_id", "until", "day"),
            ("deployment_id", "advisory_id", "until", "day"),
        )
        day = require_day(body)
        until = require_int(body["until"], "until", 0)
        if until < day:
            fail("until must not be earlier than day")
        return {
            "deployment_id": require_id(
                body["deployment_id"], "deployment_id"),
            "advisory_id": require_id(body["advisory_id"], "advisory_id"),
            "until": until,
            "day": day,
        }

    def _validate_scan(self, body):
        require_object(body, "body", ("day", "packages"),
                       ("day", "packages"))
        packages_raw = require_list(body["packages"], "packages")
        packages = []
        seen = set()
        for item in packages_raw:
            require_object(item, "package", SCAN_ITEM_KEYS,
                           ("package", "version"))
            ecosystem = require_ecosystem(item)
            package = require_package(item["package"])
            key = (ecosystem, package)
            if key in seen:
                fail("a package may be listed only once")
            seen.add(key)
            version = require_version(item["version"], "version", ecosystem)
            packages.append({
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
            })
        packages.sort(key=lambda entry: (entry["ecosystem"], entry["package"]))
        return {"day": require_day(body), "packages": packages}

    def _validate_change(self, body):
        require_object(body, "body", ("day", "criticality", "windows"),
                       ("day",))
        if "criticality" not in body and "windows" not in body:
            fail("a change needs criticality, windows or both")
        spec = {"day": require_day(body), "criticality": None,
                "windows": None}
        if "criticality" in body:
            spec["criticality"] = require_int(
                body["criticality"], "criticality", 1, 5
            )
        if "windows" in body:
            spec["windows"] = require_windows(body["windows"])
        return spec

    def _validate_plan(self, body):
        require_object(body, "body", ("day", "slots"), ("day", "slots"))
        return {
            "day": require_day(body),
            "slots": require_int(body["slots"], "slots", 0, 1000),
        }

    # ------------------------------------------------------------------
    # operations: validate state, then return events to commit
    # ------------------------------------------------------------------
    @staticmethod
    def _stale(day, world):
        if day < world.highest_day:
            raise ApiError(409, "stale_time", "day is older than the newest day")

    def _op_tokens(self, identity, spec):
        world = self.server.app.world
        self._stale(spec["day"], world)
        if spec["target"] == "team" and spec["team_id"] not in world.teams:
            raise ApiError(404, "not_found", "unknown team")
        if spec["token"] in world.used_tokens:
            raise ApiError(409, "token_taken", "token was already used")
        if spec["target"] == "team":
            new_identity = identity_of_team(spec["team_id"])
        else:
            new_identity = spec["target"]
        events = [
            {
                "t": "token", "identity": new_identity,
                "token": spec["token"], "day": spec["day"],
            }
        ]
        if spec["target"] == "team":
            payload = {
                "token": {"team_id": spec["team_id"], "day": spec["day"]}
            }
        else:
            payload = {"token": {"role": spec["target"], "day": spec["day"]}}
        return 200, payload, events

    def _op_release(self, identity, spec):
        world = self.server.app.world
        self._stale(spec["day"], world)
        key = (spec["ecosystem"], spec["package"])
        version_key = parse_version(spec["ecosystem"], spec["version"])
        if version_key in world.released.get(key, {}):
            raise ApiError(409, "already_released", "release already published")
        events = [
            {
                "t": "release", "ecosystem": spec["ecosystem"],
                "package": spec["package"], "version": spec["version"],
                "day": spec["day"],
                "requires": [
                    {"package": req["package"], "range": dict(req["range"])}
                    for req in spec["requires"]
                ],
            }
        ]
        payload = {
            "release": {
                "ecosystem": spec["ecosystem"],
                "package": spec["package"],
                "version": spec["version"],
                "day": spec["day"],
                "requires": [
                    {"package": req["package"], "range": dict(req["range"])}
                    for req in spec["requires"]
                ],
            }
        }
        return 201, payload, events

    def _op_yank(self, identity, spec):
        world = self.server.app.world
        self._stale(spec["day"], world)
        record = world.release_text(
            spec["ecosystem"], spec["package"], spec["version"]
        )
        if record is None:
            raise ApiError(409, "unknown_release", "no such release")
        if record["yanked_day"] is not None:
            raise ApiError(409, "already_yanked", "release already yanked")
        events = [
            {
                "t": "yank", "ecosystem": spec["ecosystem"],
                "package": spec["package"], "version": record["version"],
                "day": spec["day"],
            }
        ]
        payload = {
            "yank": {
                "ecosystem": spec["ecosystem"],
                "package": spec["package"],
                "version": record["version"],
                "day": spec["day"],
            }
        }
        return 200, payload, events

    def _op_freeze(self, identity, spec):
        world = self.server.app.world
        self._stale(spec["day"], world)
        team = require_team_or_ops(identity)
        dep_id = spec["deployment_id"]
        if dep_id not in world.deployments:
            raise ApiError(404, "not_found", "unknown deployment")
        if team is not None and world.deployments[dep_id]["team_id"] != team:
            raise ApiError(404, "not_found", "unknown deployment")
        events = [
            {
                "t": "freeze", "deployment_id": dep_id,
                "from": spec["from"], "until": spec["until"],
                "day": spec["day"],
            }
        ]
        payload = {
            "freeze": {
                "deployment_id": dep_id,
                "from": spec["from"],
                "until": spec["until"],
                "day": spec["day"],
            }
        }
        return 201, payload, events

    def _op_advisory(self, identity, spec):
        world = self.server.app.world
        self._stale(spec["day"], world)
        if spec["advisory_id"] in world.advisories:
            raise ApiError(409, "already_exists", "advisory already published")
        events = [
            {
                "t": "advisory",
                "advisory": {
                    "advisory_id": spec["advisory_id"],
                    "ecosystem": spec["ecosystem"],
                    "package": spec["package"],
                    "ranges": spec["ranges"],
                    "severity": spec["severity"],
                    "likelihood": spec["likelihood"],
                },
                "day": spec["day"],
            }
        ]
        payload = {
            "advisory": advisory_payload(
                advisory_id=spec["advisory_id"],
                ecosystem=spec["ecosystem"],
                package=spec["package"],
                ranges=spec["ranges"],
                severity=spec["severity"],
                likelihood=spec["likelihood"],
                published_day=spec["day"],
                exploited_day=None,
                amended_day=None,
                withdrawn_day=None,
            )
        }
        return 201, payload, events

    @staticmethod
    def _withdrawn(adv):
        return World._last_event_day(adv, "withdraw") is not None

    def _op_amendment(self, identity, adv_id, spec):
        world = self.server.app.world
        self._stale(spec["day"], world)
        adv = world.advisories[adv_id]
        if self._withdrawn(adv):
            raise ApiError(409, "withdrawn", "advisory was withdrawn")
        event = {"t": "amend", "advisory_id": adv_id, "day": spec["day"]}
        ranges = adv["ranges"]
        severity = adv["severity"]
        if spec["ranges"] is not None:
            event["ranges"] = spec["ranges"]
            ranges = spec["ranges"]
        if spec["severity"] is not None:
            event["severity"] = spec["severity"]
            severity = spec["severity"]
        payload = {
            "advisory": advisory_payload(
                advisory_id=adv_id,
                ecosystem=adv["ecosystem"],
                package=adv["package"],
                ranges=ranges,
                severity=severity,
                likelihood=adv["likelihood"],
                published_day=adv["published_day"],
                exploited_day=(
                    adv["exploit"]["since"] if adv["exploit"] else None
                ),
                amended_day=spec["day"],
                withdrawn_day=World._last_event_day(adv, "withdraw"),
            )
        }
        return 200, payload, [event]

    def _op_withdrawal(self, identity, adv_id, spec):
        world = self.server.app.world
        day = spec["day"]
        self._stale(day, world)
        adv = world.advisories[adv_id]
        if self._withdrawn(adv):
            raise ApiError(409, "withdrawn", "advisory was withdrawn")
        events = [{"t": "withdraw", "advisory_id": adv_id, "day": day}]
        payload = {
            "advisory": advisory_payload(
                advisory_id=adv_id,
                ecosystem=adv["ecosystem"],
                package=adv["package"],
                ranges=adv["ranges"],
                severity=adv["severity"],
                likelihood=adv["likelihood"],
                published_day=adv["published_day"],
                exploited_day=(
                    adv["exploit"]["since"] if adv["exploit"] else None
                ),
                amended_day=World._last_event_day(adv, "amend"),
                withdrawn_day=day,
            )
        }
        return 200, payload, events

    def _op_exploited(self, identity, adv_id, spec):
        world = self.server.app.world
        day = spec["day"]
        since = spec["since"]
        self._stale(day, world)
        adv = world.advisories[adv_id]
        if self._withdrawn(adv):
            raise ApiError(409, "withdrawn", "advisory was withdrawn")
        if adv["exploit"] is not None:
            raise ApiError(409, "already_exploited", "advisory already flagged")
        exploited_day = day if since is None else since
        if exploited_day < adv["published_day"]:
            raise ApiError(
                409, "before_publication",
                "an advisory cannot be exploited before publication",
            )
        event = {"t": "exploited", "advisory_id": adv_id, "day": day,
                 "since": exploited_day}
        payload = {
            "advisory": advisory_payload(
                advisory_id=adv_id,
                ecosystem=adv["ecosystem"],
                package=adv["package"],
                ranges=adv["ranges"],
                severity=adv["severity"],
                likelihood=adv["likelihood"],
                published_day=adv["published_day"],
                exploited_day=exploited_day,
                amended_day=World._last_event_day(adv, "amend"),
                withdrawn_day=World._last_event_day(adv, "withdraw"),
            )
        }
        return 200, payload, [event]

    def _op_acceptance(self, identity, spec):
        world = self.server.app.world
        day = spec["day"]
        self._stale(day, world)
        team = require_team_or_ops(identity)
        dep_id = spec["deployment_id"]
        adv_id = spec["advisory_id"]
        if dep_id not in world.deployments:
            raise ApiError(404, "not_found", "unknown deployment")
        if team is not None and world.deployments[dep_id]["team_id"] != team:
            raise ApiError(404, "not_found", "unknown deployment")
        pair = (dep_id, adv_id)
        if (
            adv_id not in world.advisories
            or world._interval_at(pair, world.highest_day) is None
        ):
            raise ApiError(
                409, "not_exposed", "the deployment has no open exposure"
            )
        events = [
            {
                "t": "acceptance", "deployment_id": dep_id,
                "advisory_id": adv_id, "from": day, "until": spec["until"],
                "day": day,
            }
        ]
        payload = {
            "acceptance": {
                "deployment_id": dep_id,
                "advisory_id": adv_id,
                "from": day,
                "until": spec["until"],
            }
        }
        return 201, payload, events

    def _op_scan(self, identity, dep_id, spec):
        world = self.server.app.world
        day = spec["day"]
        oldest = max(world.highest_day - LATE_SCAN_WINDOW, world.scan_floor)
        if day < oldest:
            raise ApiError(
                409, "stale_time",
                "day is older than a scan may arrive",
            )
        for item in spec["packages"]:
            key = (item["ecosystem"], item["package"])
            version_key = parse_version(item["ecosystem"], item["version"])
            if version_key not in world.released.get(key, {}):
                raise ApiError(409, "unknown_release", "no such release")
        events = [
            {
                "t": "scan", "deployment_id": dep_id,
                "packages": spec["packages"], "day": spec["day"],
            }
        ]
        # Compute the response as the deployment looks on the scan's day.
        dep = world.deployments[dep_id]
        criticality, windows = world.values_at(dep_id, spec["day"])
        payload = {
            "deployment": {
                "deployment_id": dep_id,
                "team_id": dep["team_id"],
                "criticality": criticality,
                "windows": list(windows),
                "packages": [
                    {
                        "ecosystem": item["ecosystem"],
                        "package": item["package"],
                        "version": item["version"],
                    }
                    for item in spec["packages"]
                ],
                "last_scan_day": spec["day"],
            }
        }
        return 200, payload, events

    def _op_change(self, identity, dep_id, spec):
        world = self.server.app.world
        self._stale(spec["day"], world)
        events = [
            {
                "t": "change", "deployment_id": dep_id, "day": spec["day"],
                "criticality": spec["criticality"], "windows": spec["windows"],
            }
        ]
        old_crit, old_windows = world.values_at(dep_id, spec["day"])
        new_crit = (spec["criticality"] if spec["criticality"] is not None
                    else old_crit)
        new_windows = (spec["windows"] if spec["windows"] is not None
                       else list(old_windows))
        dep = world.deployments[dep_id]
        payload = {
            "deployment": {
                "deployment_id": dep_id,
                "team_id": dep["team_id"],
                "criticality": new_crit,
                "windows": list(new_windows),
                "packages": [
                    {
                        "ecosystem": key[0],
                        "package": key[1],
                        "version": dep["packages"][key],
                    }
                    for key in sorted(dep["packages"])
                ],
                "last_scan_day": dep["last_scan_day"],
            }
        }
        return 200, payload, events

    def _op_plan(self, identity, spec):
        world = self.server.app.world
        self._stale(spec["day"], world)
        if spec["day"] in world.plans:
            raise ApiError(409, "already_planned", "a plan exists for that day")
        upgrades = world.build_plan(spec["day"], spec["slots"])
        events = [
            {
                "t": "plan", "day": spec["day"], "slots": spec["slots"],
                "upgrades": upgrades,
            }
        ]
        payload = {
            "plan": {
                "day": spec["day"],
                "slots": spec["slots"],
                "upgrades": [dict(u) for u in upgrades],
            }
        }
        return 201, payload, events

    # ------------------------------------------------------------------
    # GET /exposures
    # ------------------------------------------------------------------
    def _exposures(self, identity, query):
        app = self.server.app
        world = app.world
        team = require_team_or_ops(identity)

        deployment_id = None
        if "deployment_id" in query:
            raw = query["deployment_id"]
            if len(raw) != 1:
                fail("deployment_id must be given once")
            deployment_id = raw[0]
            if (
                not ID_RE.match(deployment_id)
                or deployment_id not in world.deployments
            ):
                raise ApiError(404, "not_found", "unknown deployment")
            if team is not None and (
                world.deployments[deployment_id]["team_id"] != team
            ):
                raise ApiError(404, "not_found", "unknown deployment")

        ecosystem = None
        if "ecosystem" in query:
            raw = query["ecosystem"]
            if len(raw) != 1:
                fail("ecosystem must be given once")
            if raw[0] not in ECOSYSTEMS:
                fail("ecosystem must be one of plain, wren, heron and crane")
            ecosystem = raw[0]

        limit = 100
        if "limit" in query:
            raw = query["limit"]
            if len(raw) != 1:
                fail("limit must be given once")
            if not re.match(r"^(0|[1-9][0-9]*)\Z", raw[0]):
                fail("limit must be an integer")
            limit = int(raw[0])
            if limit < 1 or limit > 500:
                fail("limit must be between 1 and 500")

        after = None
        if "after" in query:
            raw = query["after"]
            if len(raw) != 1:
                fail("after must be given once")
            parts = raw[0].split("/")
            if len(parts) != 2:
                fail("after must be two ids joined by /")
            after = (
                require_id(parts[0], "after deployment_id"),
                require_id(parts[1], "after advisory_id"),
            )

        as_of = self._as_of(query)
        known = self._known(query, as_of)
        items, has_more = world.list_exposures(
            team, deployment_id, ecosystem, after, limit, as_of=as_of,
            known=known,
        )
        self._send(200, {"exposures": items, "has_more": has_more})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 512


class App:
    def __init__(self, storage):
        self.lock = threading.RLock()
        self.world = World(storage)

    def caller_for(self, token):
        if token is None:
            raise ApiError(401, "unauthenticated", "missing bearer token")
        identity = self.world.tokens.get(token)
        if identity is None:
            raise ApiError(401, "unauthenticated", "unknown token")
        return identity


def main():
    # An empty host binds every interface; the platform maps PORT.
    host = os.environ.get("HOST") or ""
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/data")
    storage = Storage(data_dir)
    app = App(storage)
    server = Server((host, port), Handler)
    server.app = app

    def stop(signum, frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    sys.stderr.write("exposure listening on %d\n" % port)
    sys.stderr.flush()
    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.server_close()
        storage.close()


if __name__ == "__main__":
    main()
