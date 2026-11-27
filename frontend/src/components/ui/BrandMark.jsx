import { Lock } from 'lucide-react';

/**
 * Clean flat geometric brand mark synced with active CSS theme variables.
 */
export default function BrandMark({ compact = false }) {
  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <div className="h-8 w-8 rounded-[6px] bg-[var(--vt-primary)] flex items-center justify-center text-[var(--vt-primary-contrast)] shrink-0">
        <Lock className="w-4 h-4" strokeWidth={2} aria-hidden="true" />
      </div>
      {!compact && (
        <div className="flex items-baseline gap-2">
          <span className="font-semibold tracking-tight text-[var(--vt-text)] text-[17px]">
            VaultTrail
          </span>
          <span className="text-[11px] font-medium text-[var(--vt-muted)] hidden sm:inline">
            Secure Vault
          </span>
        </div>
      )}
    </div>
  );
}
