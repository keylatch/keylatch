// FirstRun — the six-step onboarding wizard on /api/onboarding: vault, connect, broker,
// agents, check, try. The text of every step comes from onboardingCopy.json, so the app
// says what the CLI and the docs say.
import { useCallback, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { CheckCircle2 } from "lucide-react";
import { useSession, canMintTokens } from "@/lib/session";
import { scopeAtLeast } from "@/lib/scope";
import { api } from "@/lib/api";
import { useRequest } from "@/lib/useRequest";
import { Button } from "@/components/ui/button";
import { KeylatchLogo } from "@/components/KeylatchLogo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { Loading, ErrorState } from "@/components/state";
import type { OnboardingStepId } from "@/lib/types";
import { StepAgents } from "./StepAgents";
import { StepBroker } from "./StepBroker";
import { StepCheck } from "./StepCheck";
import { StepConnect } from "./StepConnect";
import { StepHeading } from "./StepHeading";
import { StepInstallCLI } from "./StepInstallCLI";
import { StepTry } from "./StepTry";
import { StepVault } from "./StepVault";
import { stepCopy, ui, type ExtraItem, type OnboardingState } from "./onboarding";
import type { StepProps } from "./StepShell";

const STEP_IMAGES: Record<OnboardingStepId, string> = {
  vault: "/onboarding/img01.png",
  connect: "/onboarding/img02.png",
  broker: "/onboarding/img03.png",
  agents: "/onboarding/img04.png",
  check: "/onboarding/img04.png",
  try: "/onboarding/img04.png",
};

/** Side-panel illustration — full-height, 50% width, image covers the panel. */
function OnboardingVisual({ src }: { src: string }) {
  return (
    <div className="hidden lg:block lg:w-1/2 lg:shrink-0 relative overflow-hidden" style={{ maxWidth: 592 }} aria-hidden="true">
      <img key={src} className="absolute inset-0 h-full w-full object-cover" src={src} alt="" draggable={false} />
    </div>
  );
}

/** FirstRun — loads the flow's state, then walks it. */
export function FirstRun() {
  const session = useSession();
  // A demo or status-only session has nothing to set up: it goes to the dashboard.
  if (session.demo || !scopeAtLeast(session.scope, "setup")) return <Navigate to="/" replace />;
  return <FirstRunSteps />;
}

function FirstRunSteps() {
  const load = useRequest((signal) => api.get<OnboardingState>("/api/onboarding", { signal }));
  const { setData } = load;
  const refresh = useCallback(async () => {
    setData(await api.get<OnboardingState>("/api/onboarding"));
  }, [setData]);

  return (
    <div className="flex h-[100dvh] bg-background overflow-hidden flex-col">
      {load.status === "ready" ? (
        <Wizard state={load.data} refresh={refresh} />
      ) : (
        <>
          <header className="h-14 shrink-0 border-b border-border flex items-center px-6">
            <KeylatchLogo className="h-7 w-auto" />
          </header>
          <main id="main-content" className="flex-1 overflow-y-auto pt-16">
            <div className="mx-auto w-full px-8" style={{ maxWidth: 480 }}>
              {load.status === "loading" && <Loading label={ui("first_load")} inline />}
              {load.status === "error" && <ErrorState error={load.error} what={ui("first_error")} onRetry={load.reload} />}
            </div>
          </main>
        </>
      )}
    </div>
  );
}

const STEP_VIEWS: Record<OnboardingStepId, (p: StepProps, extras: ExtraItem[]) => React.ReactNode> = {
  vault: (p) => <StepVault {...p} />,
  connect: (p) => <StepConnect {...p} />,
  broker: (p, extras) => <StepBroker {...p} extras={extras} />,
  agents: (p) => <StepAgents {...p} />,
  check: (p) => <StepCheck {...p} />,
  try: (p) => <StepTry {...p} />,
};

function Wizard({ state, refresh }: { state: OnboardingState; refresh: () => Promise<void> }) {
  const total = state.copy_keys.length;
  // A re-run starts at the first step that is not done, or at the end when all are.
  const [index, setIndex] = useState(() => {
    const next = state.next ? state.copy_keys.indexOf(state.next) : total;
    return next < 0 ? 0 : next;
  });
  // Until the person moves, nothing takes focus; after that every step heading does.
  const [moved, setMoved] = useState(false);

  const go = (to: number) => {
    setMoved(true);
    setIndex(Math.min(Math.max(to, 0), total));
  };
  const finished = index >= total;
  const id = state.copy_keys[Math.min(index, total - 1)];

  const props = (stepId: OnboardingStepId): StepProps | null => {
    const step = state.steps.find((s) => s.id === stepId);
    if (!step) return null;
    return {
      step,
      text: stepCopy(state, stepId),
      focusHeading: moved,
      onDone: () => {
        void refresh().finally(() => go(index + 1));
      },
      onSkip: () => go(index + 1),
    };
  };
  const current = finished ? null : props(id);

  return (
    <>
      <header className="h-14 shrink-0 border-b border-border relative flex items-center px-6 z-10">
        <div className="flex items-center gap-3 flex-1">
          {index > 0 && (
            <button
              type="button"
              onClick={() => go(index - 1)}
              aria-label={ui("go_back")}
              className="inline-flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="m15 18-6-6 6-6" />
              </svg>
            </button>
          )}
          <KeylatchLogo className="h-7 w-auto" />
        </div>

        <ol
          className="absolute left-1/2 -translate-x-1/2 flex items-center gap-2"
          aria-label={ui("progress")}
        >
          {state.copy_keys.map((key, i) => {
            const step = state.steps.find((s) => s.id === key);
            const status = step?.status ?? "pending";
            return (
              <li
                key={key}
                aria-current={i === index ? "step" : undefined}
                aria-label={ui("step_of", { n: i + 1, total, title: step?.title ?? key, status: status === "not-applicable" ? ui("not_needed") : status })}
                className={
                  i === index
                    ? "h-1.5 w-6 rounded-full bg-primary"
                    : status === "done"
                    ? "h-1.5 w-1.5 rounded-full bg-primary/60"
                    : "h-1.5 w-1.5 rounded-full bg-border"
                }
              />
            );
          })}
        </ol>

        <div className="flex items-center flex-1 justify-end">
          <ThemeToggle />
        </div>
      </header>

      <div className="flex flex-1 overflow-hidden">
        <main id="main-content" className="flex-1 overflow-y-auto pt-16 pb-16">
          <div className="mx-auto w-full px-8" style={{ maxWidth: 480 }}>
            {current && STEP_VIEWS[id](current, state.extras)}
            {finished && <StepDone />}
          </div>
        </main>
        <OnboardingVisual src={STEP_IMAGES[id]} />
      </div>
    </>
  );
}

// ── Done ─────────────────────────────────────────────────────────────────────

export function StepDone() {
  const navigate = useNavigate();
  // Issuing a token needs a token-minting session; hide the shortcut otherwise.
  const canMint = canMintTokens(useSession());

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <CheckCircle2 size={28} strokeWidth={1.5} className="text-emerald-500 shrink-0" aria-hidden="true" />
        <StepHeading>{ui("done_title")}</StepHeading>
      </div>

      <p className="text-sm text-muted-foreground">
        {ui("done_body")}
      </p>

      <div className="space-y-2 pt-2">
        {canMint && (
          <Button type="button" className="w-full" onClick={() => navigate("/tokens")}>
            {ui("done_token")}
          </Button>
        )}
        <Button type="button" variant={canMint ? "outline" : "default"} className="w-full" onClick={() => navigate("/")}>
          {ui("done_home")}
        </Button>
      </div>

      {/* Optional CLI install nudge */}
      <StepInstallCLI />
    </div>
  );
}

// Re-export step components for testing / lazy-loading.
export { StepVault } from "./StepVault";
export { StepConnect } from "./StepConnect";
export { StepBroker } from "./StepBroker";
export { StepAgents } from "./StepAgents";
export { StepCheck } from "./StepCheck";
export { StepTry } from "./StepTry";
export { StepInstallCLI } from "./StepInstallCLI";
