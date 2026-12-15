import type { SVGProps } from "react";

type P = SVGProps<SVGSVGElement>;

function base(props: P): P {
  return {
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.7,
    strokeLinecap: "round",
    strokeLinejoin: "round",
    width: 20,
    height: 20,
    "aria-hidden": true,
    focusable: false,
    ...props,
  };
}

export function ShieldIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3z" />
      <path d="M9.5 12l2 2 3.5-4" />
    </svg>
  );
}

export function LockIcon(props: P) {
  return (
    <svg {...base(props)}>
      <rect x="5" y="11" width="14" height="9" rx="2" />
      <path d="M8 11V8a4 4 0 0 1 8 0v3" />
      <circle cx="12" cy="15.5" r="1.2" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function GlobeIcon(props: P) {
  return (
    <svg {...base(props)}>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M3.5 12h17M12 3.5c2.5 2.3 3.8 5.2 3.8 8.5s-1.3 6.2-3.8 8.5c-2.5-2.3-3.8-5.2-3.8-8.5S9.5 5.8 12 3.5z" />
    </svg>
  );
}

export function MailIcon(props: P) {
  return (
    <svg {...base(props)}>
      <rect x="3.5" y="6" width="17" height="12" rx="2" />
      <path d="M4 8l8 5.5L20 8" />
    </svg>
  );
}

export function CookieIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M12 3.5a8.5 8.5 0 1 0 8.5 8.5c-1.8.3-3-.7-3.2-2.2-.1-1.2-.9-2.2-2-2.5C13.9 6.9 12.9 5.4 12 3.5z" />
      <circle cx="9" cy="10" r="1" fill="currentColor" stroke="none" />
      <circle cx="13.5" cy="14.5" r="1" fill="currentColor" stroke="none" />
      <circle cx="8.5" cy="15.5" r="0.8" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function NetworkIcon(props: P) {
  return (
    <svg {...base(props)}>
      <circle cx="12" cy="5.5" r="2.3" />
      <circle cx="6" cy="18" r="2.3" />
      <circle cx="18" cy="18" r="2.3" />
      <path d="M10.6 7.3L7.2 15.9M13.4 7.3l3.4 8.6M8.3 18h7.4" />
    </svg>
  );
}

export function DocIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M7 3.5h7L18 8v12a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 6 20V5A1.5 1.5 0 0 1 7 3.5z" />
      <path d="M14 3.5V8h4M9.5 12h6M9.5 15.5h6" />
    </svg>
  );
}

export function CodeIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M8.5 8.5L4.5 12l4 3.5M15.5 8.5l4 3.5-4 3.5" />
    </svg>
  );
}

export function RedirectIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M5 12h11M11.5 6.5L17 12l-5.5 5.5" />
      <path d="M5 5v14" />
    </svg>
  );
}

export function ApiIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M8 4.5L4.5 8 8 11.5M16 12.5l3.5 3.5L16 19.5M14.5 3.5l-5 17" transform="translate(0,-1)" />
    </svg>
  );
}

export function PuzzleIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M10 4h4v2.5a2.5 2.5 0 1 0 2.5 2.5H19v4h-2.5a2.5 2.5 0 1 0-2.5 2.5V18h-4v-2.5a2.5 2.5 0 1 0-2.5-2.5H5v-4h2.5A2.5 2.5 0 1 0 10 6.5V4z" />
    </svg>
  );
}

export function FingerprintIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M12 11a3 3 0 0 1 3 3c0 2 .3 3.8 1 5.5M12 14c0 2.5-.2 4.8-.8 7M8.8 6.2A7 7 0 0 1 19 12c0 1.5-.1 3-.3 4.4M5 12a7 7 0 0 1 1.6-4.4M9 12a3 3 0 0 1 6 0c0 3-.2 5.8-1 8.4" />
    </svg>
  );
}

export function RadarIcon(props: P) {
  return (
    <svg {...base(props)}>
      <circle cx="12" cy="12" r="8.5" />
      <circle cx="12" cy="12" r="4.5" />
      <circle cx="12" cy="12" r="1" fill="currentColor" stroke="none" />
      <path d="M12 12L18.5 5.5" />
    </svg>
  );
}

export function KeyIcon(props: P) {
  return (
    <svg {...base(props)}>
      <circle cx="8.5" cy="15.5" r="4.5" />
      <path d="M11.8 12.2L19 5M16.5 5.5l2.5 2.5M14 8l2 2" />
    </svg>
  );
}

export function CloudIcon(props: P) {
  return (
    <svg {...base(props)}>
      <path d="M6.5 18.5a4 4 0 0 1-.4-7.97A5.5 5.5 0 0 1 17 8.8a4.25 4.25 0 0 1 .5 9.7H6.5z" />
    </svg>
  );
}

export function CheckIcon(props: P) {
  return (
    <svg {...base(props)} width={12} height={12} strokeWidth={2.4}>
      <path d="M4.5 12.5l5 5L19.5 7" />
    </svg>
  );
}

export function XIcon(props: P) {
  return (
    <svg {...base(props)} width={11} height={11} strokeWidth={2.4}>
      <path d="M6 6l12 12M18 6L6 18" />
    </svg>
  );
}

export function AlertIcon(props: P) {
  return (
    <svg {...base(props)} width={12} height={12} strokeWidth={2.2}>
      <path d="M12 5v6" />
      <circle cx="12" cy="16.5" r="1.1" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function InfoIcon(props: P) {
  return (
    <svg {...base(props)} width={12} height={12} strokeWidth={2.2}>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 11v5" />
      <circle cx="12" cy="8" r="1.1" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function CopyIcon(props: P) {
  return (
    <svg {...base(props)} width={14} height={14}>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" transform="translate(1,1)" />
    </svg>
  );
}

export function DownloadIcon(props: P) {
  return (
    <svg {...base(props)} width={15} height={15}>
      <path d="M12 4v11M7 11l5 5 5-5M5 20h14" />
    </svg>
  );
}

export function ChevronIcon(props: P) {
  return (
    <svg {...base(props)} width={16} height={16}>
      <path d="M6 9l6 6 6-6" />
    </svg>
  );
}

export function ArrowRightIcon(props: P) {
  return (
    <svg {...base(props)} width={18} height={18}>
      <path d="M4 12h15M13.5 6L19 12l-5.5 6" />
    </svg>
  );
}

export function CategoryIcon({ icon, ...props }: { icon: string } & P) {
  switch (icon) {
    case "shield": return <ShieldIcon {...props} />;
    case "lock": return <LockIcon {...props} />;
    case "globe": return <GlobeIcon {...props} />;
    case "mail": return <MailIcon {...props} />;
    case "cookie": return <CookieIcon {...props} />;
    case "network": return <NetworkIcon {...props} />;
    case "doc": return <DocIcon {...props} />;
    case "code": return <CodeIcon {...props} />;
    case "redirect": return <RedirectIcon {...props} />;
    case "api": return <ApiIcon {...props} />;
    case "puzzle": return <PuzzleIcon {...props} />;
    case "fingerprint": return <FingerprintIcon {...props} />;
    case "radar": return <RadarIcon {...props} />;
    case "key": return <KeyIcon {...props} />;
    case "cloud": return <CloudIcon {...props} />;
    default: return <ShieldIcon {...props} />;
  }
}
