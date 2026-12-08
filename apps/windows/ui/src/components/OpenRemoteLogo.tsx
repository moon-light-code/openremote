export function OpenRemoteLogo({ size = 32 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-label="OpenRemote"
    >
      <defs>
        <linearGradient id="orBg" x1="4" y1="4" x2="60" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0F172A" />
          <stop offset="100%" stopColor="#0D9488" />
        </linearGradient>
      </defs>
      <rect x="4" y="4" width="56" height="56" rx="14" fill="url(#orBg)" stroke="#2DD4BF" strokeOpacity="0.55" strokeWidth="1.5" />
      <circle cx="25.5" cy="34" r="11.5" stroke="#2DD4BF" strokeWidth="4.8" />
      <circle cx="39.5" cy="28" r="11.5" stroke="#38BDF8" strokeWidth="4.8" />
      <circle cx="25.5" cy="34" r="3.4" fill="#F0FDFA" />
      <circle cx="39.5" cy="28" r="3.4" fill="#F0FDFA" />
    </svg>
  );
}
