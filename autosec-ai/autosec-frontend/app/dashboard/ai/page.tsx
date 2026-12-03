"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Bot, Send, Sparkles, User } from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import {
  EmptyPanel,
  ErrorState,
  InlineNotice,
  LoadingState,
  PageHeader,
  SectionCard,
} from "@/app/components/dashboard/ui";
import {
  apiRequest,
  fetchScan,
  fetchScans,
  hostOf,
  sanitizeAssistantHtml,
  shortId,
  type ScanReport,
} from "@/lib/vapt-data";

type Message = { role: "user" | "assistant"; content: string };

export default function AIPage() {
  const { user } = useAuth();
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [selected, setSelected] = useState<ScanReport | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);
  const endRef = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError("");
    try {
      const list = await fetchScans(user);
      const completed = list.filter((scan) => scan.status === "completed");
      setScans(completed);
      if (completed.length) {
        const latest = [...completed].sort(
          (a, b) => new Date(b.scan_start).getTime() - new Date(a.scan_start).getTime(),
        )[0];
        setSelected(await fetchScan(user, latest.scan_id));
        setMessages([]);
      } else {
        setSelected(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load AI analysis");
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void load();
  }, [load]);
  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  const analysis = selected?.ai_analysis;

  const sections = useMemo(
    () =>
      [
        { title: "Risk rating", value: analysis?.risk_rating || selected?.ai_risk_rating },
        { title: "Summary", value: analysis?.summary || selected?.ai_summary },
        { title: "Attacker narrative", value: analysis?.attacker_narrative },
      ].filter((item) => item.value),
    [analysis, selected],
  );

  const selectScan = async (scan: ScanReport) => {
    if (!user) return;
    setSending(true);
    try {
      setSelected(await fetchScan(user, scan.scan_id));
      setMessages([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load assessment context");
    } finally {
      setSending(false);
    }
  };

  const send = async () => {
    const message = input.trim();
    if (!message || !selected || !user || sending) return;
    const nextMessages: Message[] = [...messages, { role: "user", content: message }];
    setMessages(nextMessages);
    setInput("");
    setSending(true);
    try {
      const response = await apiRequest<{ reply: string; used_ai: boolean }>(user, "/chat", {
        method: "POST",
        body: JSON.stringify({
          message,
          history: messages.slice(-10),
          scan_context: selected,
        }),
      });
      setMessages((current) => [
        ...current,
        { role: "assistant", content: sanitizeAssistantHtml(response.reply) },
      ]);
    } catch (err) {
      setMessages((current) => [
        ...current,
        {
          role: "assistant",
          content: err instanceof Error ? `Request failed: ${err.message}` : "Request failed",
        },
      ]);
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="space-y-6 lg:space-y-7">
      <PageHeader
        eyebrow="Grounded intelligence"
        title="AI Analysis"
        description="Review assessment analysis and ask questions grounded in a selected completed scan."
        actions={
          <span
            className="chip"
            style={{ background: "var(--accent-subtle)", color: "var(--primary)" }}
          >
            <Sparkles className="w-3 h-3" /> Scan-context only
          </span>
        }
      />

      <InlineNotice tone="info" title="No invented analysis">
        The assistant receives only the selected scan record. It cannot see other tenants, project
        data, or unsupported integrations.
      </InlineNotice>

      {loading ? (
        <div className="app-panel">
          <LoadingState label="Loading AI context" />
        </div>
      ) : error ? (
        <div className="app-panel">
          <ErrorState message={error} onRetry={() => void load()} />
        </div>
      ) : scans.length === 0 || !selected ? (
        <div className="app-panel">
          <EmptyPanel
            icon={Sparkles}
            title="No assessment context available"
            description="Complete a scan to generate AI analysis and enable grounded questions."
            actionLabel="Start a scan"
            actionHref="/dashboard/scans/new"
          />
        </div>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[300px_minmax(0,1fr)]">
          <div className="space-y-4">
            <SectionCard title="Assessment context" subtitle="Completed scans" bodyClassName="p-2">
              <div className="space-y-1">
                {scans.map((scan) => (
                  <button
                    key={scan.scan_id}
                    onClick={() => void selectScan(scan)}
                    disabled={sending}
                    className="w-full rounded-xl px-3 py-2.5 text-left transition-colors"
                    style={{
                      background:
                        selected.scan_id === scan.scan_id ? "var(--primary-subtle)" : "transparent",
                      color:
                        selected.scan_id === scan.scan_id
                          ? "var(--primary)"
                          : "var(--text-secondary)",
                    }}
                  >
                    <p className="truncate text-[12px] font-medium">{hostOf(scan.target_url)}</p>
                    <p className="app-mono mt-0.5 text-[10px]" style={{ color: "var(--text-dim)" }}>
                      {shortId(scan.scan_id)}
                    </p>
                  </button>
                ))}
              </div>
            </SectionCard>

            <SectionCard
              title="Recorded analysis"
              subtitle="From the selected scan"
              bodyClassName="p-4"
            >
              {sections.length ? (
                <div className="space-y-4">
                  {sections.map((section) => (
                    <div key={section.title}>
                      <p className="app-kicker">{section.title}</p>
                      <p
                        className="mt-1.5 text-[11px] leading-relaxed"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        {section.value}
                      </p>
                    </div>
                  ))}
                  {!!analysis?.attack_chains?.length && (
                    <div>
                      <p className="app-kicker">Attack chains</p>
                      <ul className="mt-2 space-y-1.5">
                        {analysis.attack_chains.map((item, index) => (
                          <li
                            key={`${item}-${index}`}
                            className="text-[11px]"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            · {item}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {!!analysis?.quick_wins?.length && (
                    <div>
                      <p className="app-kicker">Quick wins</p>
                      <ul className="mt-2 space-y-1.5">
                        {analysis.quick_wins.map((item, index) => (
                          <li
                            key={`${item}-${index}`}
                            className="text-[11px]"
                            style={{ color: "var(--text-secondary)" }}
                          >
                            · {item}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  No AI analysis was recorded for this assessment.
                </p>
              )}
            </SectionCard>
          </div>

          <SectionCard
            title="Security assistant"
            subtitle={`Context: ${hostOf(selected.target_url)}`}
            bodyClassName="p-0"
            className="flex min-h-[620px] flex-col"
          >
            <div className="app-scroll flex-1 space-y-4 overflow-y-auto p-5">
              {messages.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center text-center">
                  <div
                    className="mb-4 grid h-12 w-12 place-items-center rounded-2xl"
                    style={{ background: "var(--primary-subtle)" }}
                  >
                    <Bot className="w-6 h-6" style={{ color: "var(--primary)" }} />
                  </div>
                  <p className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                    Ask about this assessment
                  </p>
                  <p className="mt-1 max-w-sm text-[11px]" style={{ color: "var(--text-muted)" }}>
                    Example: “Which findings should we remediate first, and why?”
                  </p>
                </div>
              ) : (
                messages.map((message, index) => (
                  <div
                    key={`${message.role}-${index}`}
                    className={`flex gap-3 ${message.role === "user" ? "justify-end" : ""}`}
                  >
                    {message.role === "assistant" && (
                      <span
                        className="grid h-7 w-7 shrink-0 place-items-center rounded-lg"
                        style={{ background: "var(--primary-subtle)" }}
                      >
                        <Bot className="w-3.5 h-3.5" style={{ color: "var(--primary)" }} />
                      </span>
                    )}
                    <div
                      className="max-w-[80%] rounded-xl px-3.5 py-2.5 text-[12px] leading-relaxed whitespace-pre-wrap"
                      style={{
                        background:
                          message.role === "user" ? "var(--gradient-primary)" : "var(--bg-inset)",
                        color:
                          message.role === "user"
                            ? "var(--text-on-primary)"
                            : "var(--text-secondary)",
                        border: message.role === "user" ? "none" : "1px solid var(--border)",
                      }}
                    >
                      {message.content}
                    </div>
                    {message.role === "user" && (
                      <span
                        className="grid h-7 w-7 shrink-0 place-items-center rounded-lg"
                        style={{ background: "var(--bg-inset)" }}
                      >
                        <User className="w-3.5 h-3.5" style={{ color: "var(--text-muted)" }} />
                      </span>
                    )}
                  </div>
                ))
              )}
              <div ref={endRef} />
            </div>
            <div
              className="flex items-center gap-2 p-4"
              style={{ borderTop: "1px solid var(--border)" }}
            >
              <textarea
                value={input}
                onChange={(event) => setInput(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" && !event.shiftKey) {
                    event.preventDefault();
                    void send();
                  }
                }}
                rows={2}
                placeholder="Ask a grounded question…"
                className="input resize-none text-base"
                style={{ background: "var(--bg-inset)" }}
              />
              <button
                onClick={() => void send()}
                disabled={!input.trim() || sending}
                className="btn btn-primary btn-md"
                aria-label="Send message"
              >
                <Send className="w-4 h-4" />
              </button>
            </div>
          </SectionCard>
        </div>
      )}
    </div>
  );
}
