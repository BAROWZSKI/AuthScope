"""Reviewed CLI argv builders. Never accept arbitrary shell flags from user input."""
import re
import shlex
import shutil
from .security import normalize_target

TOOL_META = {
 "subfinder": {"title":"Subfinder", "subtitle":"Passive subdomain discovery", "docs":"https://docs.projectdiscovery.io/opensource/subfinder/usage", "binary":"subfinder"},
 "katana": {"title":"Katana", "subtitle":"Web crawling and JavaScript endpoint discovery", "docs":"https://docs.projectdiscovery.io/opensource/katana/usage", "binary":"katana"},
 "nuclei": {"title":"Nuclei", "subtitle":"Template-based technology detection and checks", "docs":"https://docs.projectdiscovery.io/opensource/nuclei/running", "binary":"nuclei"},
 "dirsearch": {"title":"dirsearch", "subtitle":"Web path and file discovery", "docs":"https://github.com/maurosoria/dirsearch/blob/master/docs/usage.md", "binary":"dirsearch"},
}

# Checkboxes are intentionally limited and every unchecked option is omitted.
OPTIONS = {
 "subfinder": [
  ("all_sources", "-all", "Use all passive sources", "Slower; some providers require API keys", False),
  ("recursive", "-recursive", "Recursive-capable sources only", "May reduce available sources/results", False),
  ("collect_sources", "-cs", "Include sources in JSON output", "Add source metadata when providers supply it", True)],
 "katana": [
  ("js_crawl", "-jc", "Parse JavaScript endpoints", "Extract links/paths referenced in JavaScript", True),
  ("known_files", "-kf robotstxt,sitemapxml", "Check robots.txt and sitemap.xml", "Crawl well-known discovery files", True),
  ("ignore_query", "-iqp", "Ignore query parameter variations", "Reduce duplicate URL variations", False),
  ("form_extract", "-fx", "Extract HTML form fields", "Return form metadata in JSON output", False)],
 "nuclei": [
  ("tag_tech", "-tags tech", "Technology fingerprints", "Information-gathering tech templates", True),
  ("tag_misconfig", "-tags misconfig", "Misconfiguration templates", "Can send additional probes; enable only with permission", False),
  ("tag_exposure", "-tags exposure", "Exposure templates", "May touch sensitive paths; review program rules", False),
  ("tag_cve", "-tags cve", "CVE templates", "Potentially intrusive; never default", False),
  ("severity_low", "-severity low", "Low severity", "Allow low severity matches", True),
  ("severity_medium", "-severity medium", "Medium severity", "Allow medium severity matches", False),
  ("severity_high", "-severity high", "High severity", "Allow high severity matches", False)],
 "dirsearch": [
  ("extensions", "-e php,html,js", "Probe common extensions", "Append php/html/js variants from wordlist", True),
  ("skip_429", "--skip-on-status 429", "Stop on rate limiting", "Stop when HTTP 429 is returned", True),
  ("recursive", "-r", "Recursive discovery", "Find paths within discovered directories; more requests", False),
  ("backup", "--find-backup", "Check backups of discovered files", "Tests backup suffixes; additional requests", False),
  ("crawl", "--crawl", "Crawl discovered pages", "Adds paths learned from hyperlinks", False)]
}

def as_bool(settings, key, fallback=False):
    return settings.get(key, fallback) in (True, "on", "true", "1")


def defaults(tool):
    return {key: default for key, _, _, _, default in OPTIONS[tool]}


def bounded(settings, key, default, low, high):
    try:
        value = int(str(settings.get(key, default)))
    except (ValueError, TypeError):
        raise ValueError(f"{key} must be an integer")
    if not low <= value <= high:
        raise ValueError(f"{key} must be within {low}–{high}")
    return value


def build_command(tool, project, target_raw, settings):
    if tool not in TOOL_META:
        raise ValueError("Unknown tool")
    target = normalize_target(target_raw, project, tool)
    rate = bounded(settings, "rate", 3, 1, 10)
    concurrency = bounded(settings, "concurrency", 2, 1, 5)
    timeout = bounded(settings, "timeout", 8, 3, 20)
    flags = {key: as_bool(settings, key) for key, *_ in OPTIONS[tool]}
    binary = TOOL_META[tool]["binary"]
    if tool == "subfinder":
        cmd = [binary, "-d", target, "-oJ", "-silent", "-rl", str(rate), "-timeout", str(timeout), "-max-time", "5", "-duc"]
        for key, flag in (("all_sources", "-all"), ("recursive", "-recursive"), ("collect_sources", "-cs")):
            if flags[key]: cmd.append(flag)
    elif tool == "katana":
        depth = bounded(settings, "depth", 2, 1, 3)
        # Exact host or explicit descendants, no unrelated registered domains.
        host = re.escape(project["scope_host"])
        allowed = "(?:[a-z0-9-]+\\.)*" + host if project["include_subdomains"] else host
        scope_re = r"^https?://" + allowed + r"(?::[0-9]+)?(?:/|$)"
        cmd = [binary, "-u", target, "-j", "-silent", "-or", "-ob", "-d", str(depth),
               "-rl", str(rate), "-c", str(concurrency), "-timeout", str(timeout),
               "-cs", scope_re, "-duc"]
        if flags["js_crawl"]: cmd.append("-jc")
        if flags["known_files"]: cmd += ["-kf", "robotstxt,sitemapxml"]
        if flags["ignore_query"]: cmd.append("-iqp")
        if flags["form_extract"]: cmd.append("-fx")
    elif tool == "nuclei":
        tags = [tag for key, tag in (("tag_tech","tech"),("tag_misconfig","misconfig"),
                ("tag_exposure","exposure"),("tag_cve","cve")) if flags[key]]
        if not tags:
            raise ValueError("Select at least one Nuclei template tag")
        severities = [sev for key, sev in (("severity_low","low"),("severity_medium","medium"),
                     ("severity_high","high")) if flags[key]]
        # Info must always remain selected for tech detection.
        cmd = [binary, "-u", target, "-j", "-silent", "-or", "-ni", "-dr", "-duc",
               "-etags", "dos,fuzz,headless,code,bruteforce,oast,workflow",
               "-rl", str(rate), "-c", str(concurrency), "-timeout", str(timeout),
               "-tags", ",".join(tags), "-severity", ",".join(["info"] + severities)]
    else:
        cmd = [binary, "-u", target, "-q", "-O", "json", "-o", "{report_file}",
               "--max-rate", str(rate), "-t", str(concurrency), "--timeout", str(timeout), "--retries", "0"]
        if flags["extensions"]: cmd += ["-e", "php,html,js"]
        if flags["skip_429"]: cmd += ["--skip-on-status", "429"]
        for key, flag in (("recursive", "-r"),("backup","--find-backup"),("crawl","--crawl")):
            if flags[key]: cmd.append(flag)
    return target, cmd


def preview(cmd):
    return shlex.join(cmd)


def installed_tools():
    return {key: bool(shutil.which(meta["binary"])) for key, meta in TOOL_META.items()}
