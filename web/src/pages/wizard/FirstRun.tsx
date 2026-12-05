// FirstRun — 5-step self-sufficient onboarding wizard.
//
// Steps:
// 1. Welcome — "Get Started" button
// 2. Backend — choose from the backends the server offers, then check it
// 3. Connect — provider picker + API key
// 4. Gateway — start the local gateway
// 5. Done — next steps and optional CLI install
import { useState } from "react";
import { useSession, canMintTokens } from "@/lib/session";
import { useNavigate } from "react-router-dom";
import { CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { KeylatchLogo } from "@/components/KeylatchLogo";
import { StepBackend } from "./StepBackend";
import { StepConnect } from "./StepConnect";
import { StepGateway } from "./StepGateway";
import { StepInstallCLI } from "./StepInstallCLI";
import { StepHeading } from "./StepHeading";
import { ThemeToggle } from "@/components/ThemeToggle";

const TOTAL_STEPS = 5;

// img01–img04 map to steps 1–4; step 5 (Done) reuses img04.
const STEP_IMAGES: Record<number, string> = {
  1: "/onboarding/img01.png",
  2: "/onboarding/img02.png",
  3: "/onboarding/img03.png",
  4: "/onboarding/img04.png",
  5: "/onboarding/img04.png",
};

/** Side-panel illustration — full-height, 50% width, image covers the panel. */
function OnboardingVisual({ step }: { step: number }) {
  return (
    <div className="hidden lg:block lg:w-1/2 lg:shrink-0 relative overflow-hidden" style={{ maxWidth: 592 }} aria-hidden="true">
      <img
        key={step}
        className="absolute inset-0 h-full w-full object-cover"
        src={STEP_IMAGES[step]}
        alt=""
        draggable={false}
      />
    </div>
  );
}

/** FirstRun — zero-terminal onboarding wizard. */
export function FirstRun() {
  const [currentStep, setCurrentStep] = useState(1);
  // The backend chosen in step 2, so StepConnect names it when it stores the key.
  const [selectedBackend, setSelectedBackend] = useState("");

  // Until the person moves, nothing takes focus; after that every step heading does.
  const [moved, setMoved] = useState(false);

  const advance = () => {
    setMoved(true);
    setCurrentStep((s) => Math.min(s + 1, TOTAL_STEPS));
  };
  const goBack = () => {
    setMoved(true);
    setCurrentStep((s) => Math.max(s - 1, 1));
  };

  return (
    <div className="flex h-[100dvh] bg-background overflow-hidden flex-col">
      {/* Topbar */}
      <header className="h-14 shrink-0 border-b border-border relative flex items-center px-6 z-10">
        {/* Left — back + logo */}
        <div className="flex items-center gap-3 flex-1">
          {currentStep > 1 && (
            <button
              type="button"
              onClick={goBack}
              aria-label="Go back"
              className="inline-flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="m15 18-6-6 6-6" />
              </svg>
            </button>
          )}
          <KeylatchLogo className="h-7 w-auto" />
        </div>

        {/* Center — progress dots, truly centered */}
        <div
          className="absolute left-1/2 -translate-x-1/2 flex items-center gap-2"
          role="progressbar"
          aria-label="Wizard progress"
          aria-valuemin={1}
          aria-valuemax={TOTAL_STEPS}
          aria-valuenow={currentStep}
          aria-valuetext={`Step ${currentStep} of ${TOTAL_STEPS}`}
        >
          {Array.from({ length: TOTAL_STEPS }, (_, i) => (
            <span
              key={i}
              className={
                i + 1 === currentStep
                  ? "h-1.5 w-6 rounded-full bg-primary"
                  : i + 1 < currentStep
                  ? "h-1.5 w-1.5 rounded-full bg-primary/40"
                  : "h-1.5 w-1.5 rounded-full bg-border"
              }
            />
          ))}
        </div>

        {/* Right — theme toggle */}
        <div className="flex items-center flex-1 justify-end">
          <ThemeToggle />
        </div>
      </header>

      {/* Body: left content + right image */}
      <div className="flex flex-1 overflow-hidden">
        {/* Left: step content — top-aligned, max 480px centred */}
        <main id="main-content" className="flex-1 overflow-y-auto pt-16 pb-16">
          <div className="mx-auto w-full px-8" style={{ maxWidth: 480 }}>
          {currentStep === 1 && <StepWelcome onNext={advance} focusHeading={moved} />}
          {currentStep === 2 && (
            <StepBackend
              onNext={(backend) => {
                setSelectedBackend(backend);
                advance();
              }}
            />
          )}
          {currentStep === 3 && (
            <StepConnect backend={selectedBackend} onSuccess={advance} />
          )}
          {currentStep === 4 && <StepGateway onSuccess={advance} />}
          {currentStep === 5 && <StepDone />}
          </div>
        </main>

        {/* Right: illustration — full height, 50% width */}
        <OnboardingVisual step={currentStep} />
      </div>
    </div>
  );
}

// ── Step 1: Welcome ──────────────────────────────────────────────────────────

function StepWelcome({ onNext, focusHeading }: { onNext: () => void; focusHeading: boolean }) {
  return (
    <div className="space-y-4 text-center">
      <StepHeading className="text-2xl font-bold" focusOnMount={focusHeading}>
        Welcome to Keylatch
      </StepHeading>
      <p className="text-muted-foreground">
        Keylatch is your zero-trust credential broker for AI agents. Your
        secrets stay locked — agents never see raw API keys.
      </p>
      <p className="text-muted-foreground">
        Your credentials are encrypted and stored in your chosen backend (Keychain, 1Password, Bitwarden, or a local file). Keylatch never uploads them, never shares them with LLMs, and never includes them in MCP outputs. You stay in control.
      </p>
      <p className="text-muted-foreground">
        This wizard will have you up and running in about 2 minutes.
      </p>
      <Button type="button" className="mt-2" onClick={onNext}>
        Get Started
      </Button>
    </div>
  );
}

// ── Step 5: Done ─────────────────────────────────────────────────────────────

export function StepDone() {
  const navigate = useNavigate();
  // Issuing a token needs a token-minting session; hide the shortcut otherwise.
  const canMint = canMintTokens(useSession());

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <CheckCircle2 size={28} strokeWidth={1.5} className="text-emerald-500 shrink-0" aria-hidden="true" />
        <StepHeading>You're all set!</StepHeading>
      </div>

      <p className="text-sm text-muted-foreground">
        Your credentials are locked in the vault. Agents call the gateway with a short-lived token — raw API keys never leave your machine.
      </p>

      <div className="space-y-2 pt-2">
        {canMint && (
          <Button type="button" className="w-full" onClick={() => navigate('/tokens')}>
            Give an agent a token
          </Button>
        )}
        <Button type="button" variant={canMint ? "outline" : "default"} className="w-full" onClick={() => navigate('/')}>
          Go to Dashboard
        </Button>
      </div>

      {/* Optional CLI install nudge */}
      <StepInstallCLI />
    </div>
  );
}

// Re-export step components for testing / lazy-loading.
export { StepBackend } from "./StepBackend";
export { StepConnect } from "./StepConnect";
export { StepGateway } from "./StepGateway";
export { StepInstallCLI } from "./StepInstallCLI";
