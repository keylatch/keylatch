import { useEffect, useRef, type ReactNode } from "react";
import { cn } from "@/lib/utils";

interface StepHeadingProps {
  children: ReactNode;
  className?: string;
  /** Move keyboard focus here when the step appears, so a screen reader announces the new step. */
  focusOnMount?: boolean;
}

/** The heading of one wizard step. It takes focus when the step appears, so the step change is announced. */
export function StepHeading({ children, className, focusOnMount = true }: StepHeadingProps) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (focusOnMount) ref.current?.focus();
  }, [focusOnMount]);
  return (
    <h1 ref={ref} tabIndex={-1} className={cn("text-xl font-semibold text-foreground outline-none", className)}>
      {children}
    </h1>
  );
}
