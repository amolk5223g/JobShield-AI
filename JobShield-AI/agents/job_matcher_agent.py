"""Resume Parser & AI Job Matcher Agent powered by Tavily Web Search + Gemini/Groq LLMs."""

from __future__ import annotations

import asyncio
import json
import os
import re
from typing import Any, Optional
from urllib.parse import urlparse

from agents.analyst_agent import _extract_json_block
from agents.schemas import ParsedResumeProfile, RecommendedJob

_SKILL_TAXONOMY: list[str] = [
    "Python", "Java", "JavaScript", "TypeScript", "C++", "C#", "Go", "Rust", "SQL",
    "React", "Next.js", "Vue", "Angular", "Node.js", "Express", "FastAPI", "Django", "Flask",
    "Spring Boot", "HTML", "CSS", "Tailwind CSS", "REST API", "GraphQL",
    "PostgreSQL", "MySQL", "MongoDB", "Redis", "Supabase", "Firebase",
    "Machine Learning", "Deep Learning", "NLP", "Computer Vision", "LLM", "Generative AI",
    "PyTorch", "TensorFlow", "Scikit-learn", "XGBoost", "LightGBM", "Pandas", "NumPy",
    "Data Analysis", "Power BI", "Tableau", "Excel", "Spark",
    "Docker", "Kubernetes", "AWS", "Azure", "GCP", "Linux", "Git", "CI/CD",
    "Playwright", "Selenium", "Pytest", "Figma", "UI/UX", "Product Management",
    "Digital Marketing", "SEO", "Financial Analysis", "Accounting", "Cybersecurity",
]

_ROLE_KEYWORDS: list[tuple[str, str]] = [
    (r"machine\s+learning|deep\s+learning|pytorch|tensorflow|llm", "Machine Learning Engineer"),
    (r"data\s+scien|xgboost|scikit-learn", "Data Scientist"),
    (r"data\s+analy|power\s*bi|tableau|excel", "Data Analyst"),
    (r"fastapi|django|flask|backend|spring\s+boot|node\.?js", "Backend Developer"),
    (r"react|next\.?js|frontend|vue|angular|tailwind", "Frontend Developer"),
    (r"full\s*stack|mern", "Full Stack Developer"),
    (r"devops|docker|kubernetes|aws|terraform", "DevOps / Cloud Engineer"),
    (r"qa|testing|playwright|selenium|pytest", "QA Automation Engineer"),
    (r"ui/ux|figma|product\s+design", "UI/UX Designer"),
    (r"cybersecurity|penetration|soc\s+analyst", "Cybersecurity Analyst"),
    (r"marketing|seo|content\s+strateg", "Digital Marketing Specialist"),
]

_RESUME_PARSE_PROMPT = """You are JobShield Resume Career Analyst.
Extract a structured candidate profile from the resume text into ONLY a single valid JSON object:
- summary: concise 2-sentence summary of the candidate's background and strengths
- skills: JSON array of 5 to 18 concise technical/domain skill names explicitly evidenced in the resume
- preferred_roles: JSON array of 2 to 4 realistic target job or internship role titles matching the resume
- experience_level: one of "Student / Intern", "Entry-Level (0-2 yrs)", "Mid-Level (2-5 yrs)", "Senior (5+ yrs)"
- education: concise degree/university summary string (or empty string if absent)
- preferred_locations: JSON array of cities/countries or "Remote" mentioned in the resume
- search_queries: JSON array of 2 focused web search queries to find open jobs/internships matching this candidate
Do not invent skills or degrees not supported by the resume text."""

_JOB_RANK_PROMPT = """You are JobShield AI Career Matcher.
Given a candidate's resume profile and a list of live web search results from Tavily, evaluate which search results are actual job/internship postings or career opportunities and rank them by fit.
Return ONLY a valid JSON object:
{
  "jobs": [
    {
      "index": 0,
      "title": "Clean job title",
      "company": "Company name or job board/portal",
      "location": "City / Country / Remote / Unspecified",
      "work_mode": "Remote | Hybrid | Onsite | Unspecified",
      "match_score": 85,
      "matching_skills": ["Python", "FastAPI"],
      "missing_skills": ["Kubernetes"],
      "match_reason": "1-2 concise sentences explaining why this role matches the candidate's resume."
    }
  ]
}
Rules:
- Only reference items by their exact "index" from the input candidates; never invent URLs.
- Keep match_score realistic (0-100) based strictly on overlap between candidate skills/experience and the job snippet.
- Exclude obvious spam articles, tutorials, or irrelevant non-job pages unless no direct postings exist.
- Only list matching_skills that appear in the candidate's resume/profile."""


def _root_domain(url: str) -> str:
    host = (urlparse(url).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def _deterministic_parse_resume(
    raw_text: str, user_profile: Optional[dict[str, Any]] = None
) -> ParsedResumeProfile:
    text = (raw_text or "").strip()
    tl = text.lower()

    skills: list[str] = []
    for sk in _SKILL_TAXONOMY:
        pat = r"(?<![a-z0-9])" + re.escape(sk.lower()) + r"(?![a-z0-9])"
        if re.search(pat, tl):
            skills.append(sk)

    # Merge any skills the user saved in their profile
    for p_sk in (user_profile or {}).get("skills") or []:
        s = str(p_sk).strip()
        if s and s not in skills:
            skills.append(s)

    roles: list[str] = []
    for pat, role in _ROLE_KEYWORDS:
        if re.search(pat, tl) and role not in roles:
            roles.append(role)
    for p_role in (user_profile or {}).get("target_roles") or []:
        r = str(p_role).strip()
        if r and r not in roles:
            roles.append(r)
    if not roles:
        roles = ["Software Engineering Intern", "Software Developer"]

    is_student = bool(
        re.search(r"\b(?:b\.?tech|b\.?e\.?|bachelor|university|college|semester|cgpa|gpa|student|intern)\b", tl)
    )
    years_m = re.search(r"\b(\d+)\+?\s+years?\s+(?:of\s+)?experience\b", tl)
    if years_m and int(years_m.group(1)) >= 5:
        exp_level = "Senior (5+ yrs)"
    elif years_m and int(years_m.group(1)) >= 2:
        exp_level = "Mid-Level (2-5 yrs)"
    elif is_student and not years_m:
        exp_level = "Student / Intern"
    else:
        exp_level = "Entry-Level (0-2 yrs)"

    edu_match = re.search(
        r"((?:b\.?tech|b\.?e\.?|m\.?tech|b\.?sc|m\.?sc|bca|mca|bachelor|master)[^\n]{0,90})",
        text,
        re.IGNORECASE,
    )
    education = edu_match.group(1).strip() if edu_match else ""

    locs: list[str] = []
    user_loc = str((user_profile or {}).get("location") or "").strip()
    if user_loc:
        locs.append(user_loc)
    for city in ("Bengaluru", "Bangalore", "Hyderabad", "Pune", "Mumbai", "Delhi", "Remote"):
        if re.search(rf"\b{city}\b", text, re.IGNORECASE) and city not in locs:
            locs.append(city)

    top_skills_str = " ".join(skills[:4])
    loc_str = locs[0] if locs else ""
    queries = [
        f"{roles[0]} {top_skills_str} {loc_str} jobs apply".strip(),
        f"{roles[min(1, len(roles) - 1)]} {'intern' if 'Intern' in exp_level else 'hiring'} {top_skills_str}".strip(),
    ]

    summary = (
        f"{exp_level} candidate focused on {', '.join(roles[:2])}"
        + (f" with skills in {', '.join(skills[:6])}." if skills else ".")
    )

    return ParsedResumeProfile(
        summary=summary,
        skills=skills[:18],
        preferred_roles=roles[:4],
        experience_level=exp_level,
        education=education[:140],
        preferred_locations=locs[:4],
        search_queries=queries,
    )


def _deterministic_rank_jobs(
    candidates: list[dict[str, Any]],
    resume_skills: list[str],
    preferred_roles: list[str],
    max_results: int,
) -> list[RecommendedJob]:
    ranked: list[RecommendedJob] = []
    skill_lower_map = {s.lower(): s for s in resume_skills}
    role_tokens = {
        tok.lower()
        for r in preferred_roles
        for tok in re.findall(r"[a-zA-Z]{3,}", r)
        if tok.lower() not in ("and", "the", "for", "with")
    }

    for item in candidates:
        title = str(item.get("title") or "Job Opportunity").strip()[:140]
        url = str(item.get("url") or "").strip()
        content = str(item.get("content") or "").strip()
        if not url:
            continue
        blob = f"{title} {content}".lower()

        matched = [
            orig
            for low, orig in skill_lower_map.items()
            if re.search(rf"(?<![a-z0-9]){re.escape(low)}(?![a-z0-9])", blob)
        ]
        role_hits = sum(1 for tok in role_tokens if tok in blob)

        score = 35
        if matched:
            score += min(42, len(matched) * 12)
        if role_hits:
            score += min(18, role_hits * 7)
        if any(k in blob for k in ("apply", "hiring", "intern", "engineer", "developer", "careers", "jobs")):
            score += 5
        score = max(25, min(98, score))

        work_mode = (
            "Remote"
            if "remote" in blob
            else ("Hybrid" if "hybrid" in blob else ("Onsite" if "onsite" in blob else "Unspecified"))
        )
        missing = [
            sk
            for sk in _SKILL_TAXONOMY
            if sk.lower() not in skill_lower_map
            and re.search(rf"(?<![a-z0-9]){re.escape(sk.lower())}(?![a-z0-9])", blob)
        ][:5]

        domain = _root_domain(url)
        reason = (
            f"Matches {', '.join(matched[:4])} from your resume"
            if matched
            else f"Aligns with your target role keywords ({', '.join(preferred_roles[:2])})"
        )
        ranked.append(
            RecommendedJob(
                title=title,
                company=domain or "Career Portal",
                location="Remote" if work_mode == "Remote" else "See posting",
                work_mode=work_mode,
                url=url,
                source_domain=domain,
                match_score=score,
                matching_skills=matched[:8],
                missing_skills=missing,
                match_reason=reason + ".",
                snippet=re.sub(r"\s+", " ", content)[:260],
            )
        )

    ranked.sort(key=lambda j: j.match_score, reverse=True)
    return ranked[:max_results]


class JobMatcherAgent:
    """Parses stored user resumes and finds/ranks live jobs via Tavily API + LLMs."""

    def __init__(
        self,
        *,
        tavily_api_key: Optional[str] = None,
        gemini_api_key: Optional[str] = None,
        groq_api_key: Optional[str] = None,
        gemini_model: Optional[str] = None,
        groq_model: Optional[str] = None,
    ):
        self.tavily_api_key = tavily_api_key if tavily_api_key is not None else os.getenv("TAVILY_API_KEY")
        self.gemini_api_key = gemini_api_key if gemini_api_key is not None else os.getenv("GEMINI_API_KEY")
        self.groq_api_key = groq_api_key if groq_api_key is not None else os.getenv("GROQ_API_KEY")
        self.gemini_model = gemini_model or os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
        self.groq_model = groq_model or os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

    def _call_llm_json(self, system_prompt: str, user_prompt: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
        if self.gemini_api_key:
            try:
                from google import genai
                from google.genai import types

                client = genai.Client(
                    api_key=self.gemini_api_key,
                    http_options=types.HttpOptions(timeout=15000),
                )
                for m in dict.fromkeys([self.gemini_model, "gemini-3.1-flash-lite"]):
                    if not m:
                        continue
                    try:
                        resp = client.models.generate_content(
                            model=m,
                            contents=f"{system_prompt}\n\nINPUT:\n{user_prompt}",
                            config=types.GenerateContentConfig(
                                temperature=0.15,
                                response_mime_type="application/json",
                            ),
                        )
                        parsed = _extract_json_block(resp.text or "")
                        if isinstance(parsed, dict):
                            return parsed, "gemini"
                    except Exception:
                        continue
            except Exception:
                pass

        if self.groq_api_key:
            try:
                from groq import Groq

                client = Groq(api_key=self.groq_api_key)
                for m in dict.fromkeys([self.groq_model, "openai/gpt-oss-120b", "qwen/qwen3.8-27b"]):
                    if not m:
                        continue
                    try:
                        resp = client.chat.completions.create(
                            model=m,
                            messages=[
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                            temperature=0.15,
                            max_tokens=1600,
                        )
                        parsed = _extract_json_block(resp.choices[0].message.content or "")
                        if isinstance(parsed, dict):
                            return parsed, "groq"
                    except Exception:
                        continue
            except Exception:
                pass

        return None, None

    async def parse_resume(
        self,
        raw_text: str,
        *,
        user_profile: Optional[dict[str, Any]] = None,
    ) -> tuple[ParsedResumeProfile, str]:
        det = _deterministic_parse_resume(raw_text, user_profile=user_profile)
        prompt = (
            f"USER PROFILE HINTS: {json.dumps({k: (user_profile or {}).get(k) for k in ('full_name', 'headline', 'location', 'target_roles', 'skills')})}\n\n"
            f"RESUME TEXT:\n{raw_text[:9000]}"
        )
        llm_data, provider = await asyncio.to_thread(
            self._call_llm_json, _RESUME_PARSE_PROMPT, prompt
        )
        if not llm_data:
            return det, "deterministic"

        skills = [str(s).strip() for s in (llm_data.get("skills") or []) if str(s).strip()]
        for ds in det.skills:
            if ds.lower() not in {x.lower() for x in skills}:
                skills.append(ds)

        roles = [str(r).strip() for r in (llm_data.get("preferred_roles") or []) if str(r).strip()]
        if not roles:
            roles = det.preferred_roles

        locs = [str(l).strip() for l in (llm_data.get("preferred_locations") or []) if str(l).strip()]
        if not locs:
            locs = det.preferred_locations

        queries = [str(q).strip() for q in (llm_data.get("search_queries") or []) if str(q).strip()]
        if not queries:
            queries = det.search_queries

        parsed = ParsedResumeProfile(
            summary=str(llm_data.get("summary") or det.summary).strip()[:500],
            skills=skills[:20],
            preferred_roles=roles[:5],
            experience_level=str(llm_data.get("experience_level") or det.experience_level)[:60],
            education=str(llm_data.get("education") or det.education)[:160],
            preferred_locations=locs[:5],
            search_queries=queries[:3],
        )
        return parsed, provider or "deterministic"

    def _tavily_search(self, query: str, max_results: int = 8) -> list[dict[str, Any]]:
        if not self.tavily_api_key:
            raise ValueError("TAVILY_API_KEY is not configured on the server.")
        from tavily import TavilyClient

        client = TavilyClient(api_key=self.tavily_api_key)
        res = client.search(
            query=query,
            search_depth="basic",
            max_results=max_results,
        )
        return list(res.get("results") or [])

    async def recommend_jobs(
        self,
        *,
        resume_text: str,
        parsed_profile: dict[str, Any],
        user_profile: Optional[dict[str, Any]] = None,
        role_override: Optional[str] = None,
        location_override: Optional[str] = None,
        work_mode: str = "any",
        max_results: int = 8,
    ) -> tuple[list[str], list[RecommendedJob], str]:
        skills = [
            str(s).strip()
            for s in ((parsed_profile.get("skills") or []) + ((user_profile or {}).get("skills") or []))
            if str(s).strip()
        ]
        skills = list(dict.fromkeys(skills))
        roles = [
            str(r).strip()
            for r in ((parsed_profile.get("preferred_roles") or []) + ((user_profile or {}).get("target_roles") or []))
            if str(r).strip()
        ]
        roles = list(dict.fromkeys(roles)) or ["Software Engineer"]

        target_role = (role_override or "").strip() or roles[0]
        target_loc = (
            (location_override or "").strip()
            or str((user_profile or {}).get("location") or "").strip()
            or ((parsed_profile.get("preferred_locations") or [""])[0] if parsed_profile.get("preferred_locations") else "")
        )
        mode_kw = "" if work_mode in ("any", "", None) else f" {work_mode}"
        top_skills = " ".join(skills[:4])
        exp_level = str(parsed_profile.get("experience_level") or "")
        intern_hint = " internship" if ("intern" in exp_level.lower() or "intern" in target_role.lower()) else " job hiring"

        queries: list[str] = [
            f'"{target_role}" {top_skills} {target_loc}{mode_kw} careers apply'.strip(),
        ]
        secondary_role = roles[1] if len(roles) > 1 and not role_override else target_role
        queries.append(
            f"{secondary_role}{intern_hint} {' '.join(skills[:3])} {target_loc}{mode_kw} jobs".strip()
        )
        queries = [re.sub(r"\s+", " ", q).strip() for q in queries if q.strip()]

        # Execute Tavily searches concurrently
        raw_batches = await asyncio.gather(
            *(asyncio.to_thread(self._tavily_search, q, 8) for q in queries),
            return_exceptions=True,
        )

        candidates: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        for batch in raw_batches:
            if isinstance(batch, Exception):
                if not candidates and isinstance(batch, ValueError):
                    raise batch
                continue
            for item in batch:
                u = str(item.get("url") or "").strip()
                if not u or not u.startswith(("http://", "https://")):
                    continue
                norm_u = u.split("#")[0].rstrip("/")
                if norm_u in seen_urls:
                    continue
                seen_urls.add(norm_u)
                candidates.append(
                    {
                        "index": len(candidates),
                        "title": str(item.get("title") or "").strip(),
                        "url": u,
                        "domain": _root_domain(u),
                        "content": str(item.get("content") or "").strip()[:700],
                    }
                )

        if not candidates:
            return queries, [], "tavily"

        llm_input = {
            "candidate_profile": {
                "summary": parsed_profile.get("summary") or "",
                "experience_level": exp_level,
                "skills": skills[:18],
                "preferred_roles": roles[:4],
                "preferred_location": target_loc,
                "work_mode_preference": work_mode,
                "resume_excerpt": resume_text[:1800],
            },
            "search_candidates": candidates[:14],
        }
        llm_data, llm_provider = await asyncio.to_thread(
            self._call_llm_json, _JOB_RANK_PROMPT, json.dumps(llm_input, ensure_ascii=False)
        )

        if llm_data and isinstance(llm_data.get("jobs"), list) and llm_data["jobs"]:
            by_idx = {c["index"]: c for c in candidates}
            ranked: list[RecommendedJob] = []
            used_urls: set[str] = set()
            for entry in llm_data["jobs"]:
                if not isinstance(entry, dict):
                    continue
                idx = entry.get("index")
                if idx not in by_idx:
                    continue
                cand = by_idx[idx]
                if cand["url"] in used_urls:
                    continue
                used_urls.add(cand["url"])
                try:
                    score = int(round(float(entry.get("match_score", 60))))
                except (TypeError, ValueError):
                    score = 60
                score = max(0, min(100, score))
                ranked.append(
                    RecommendedJob(
                        title=str(entry.get("title") or cand["title"] or "Open Position")[:140],
                        company=str(entry.get("company") or cand["domain"] or "Career Portal")[:100],
                        location=str(entry.get("location") or target_loc or "Unspecified")[:100],
                        work_mode=str(entry.get("work_mode") or "Unspecified")[:30],
                        url=cand["url"],
                        source_domain=cand["domain"],
                        match_score=score,
                        matching_skills=[str(s).strip() for s in (entry.get("matching_skills") or []) if str(s).strip()][:8],
                        missing_skills=[str(s).strip() for s in (entry.get("missing_skills") or []) if str(s).strip()][:6],
                        match_reason=str(entry.get("match_reason") or "Matches skills and role profile from your stored resume.")[:320],
                        snippet=cand["content"][:260],
                    )
                )
            if ranked:
                ranked.sort(key=lambda j: j.match_score, reverse=True)
                return queries, ranked[:max_results], f"tavily+{llm_provider}"

        det_ranked = _deterministic_rank_jobs(candidates, skills, roles, max_results)
        return queries, det_ranked, "tavily+deterministic"
