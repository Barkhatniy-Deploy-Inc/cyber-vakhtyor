const paths = {
  chat: <><path d="M21 15a2 2 0 0 1-2 2H9l-5 4v-4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h15a2 2 0 0 1 2 2z"/><path d="M7 9h9M7 13h6"/></>,
  folder: <path d="M3 6a2 2 0 0 1 2-2h4l3 3h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>,
  settings: <><circle cx="12" cy="12" r="3"/><path d="m10 3-1 3-2 1-3-.5-2 3 2 2v2l-2 2 2 3 3-.5 2 1 1 3h4l1-3 2-1 3 .5 2-3-2-2v-2l2-2-2-3-3 .5-2-1-1-3z"/></>,
  profile: <><circle cx="12" cy="7" r="4"/><path d="M20 21H4v-2c0-3 4-5 8-5s8 2 8 5z"/></>,
  star: <path d="M12 3v18M3 12h18"/>,
  sparkle: <path d="M12 2c1.5 6 4 8.5 10 10-6 1.5-8.5 4-10 10C10.5 16 8 13.5 2 12 8 10.5 10.5 8 12 2Z"/>,
  heart: <path d="M20.8 4.9a5 5 0 0 0-7.1 0L12 6.6l-1.7-1.7A5 5 0 0 0 3.2 12l1.7 1.7 7.1 7.1 7.1-7.1 1.7-1.7a5 5 0 0 0 0-7.1Z"/>,
  code: <path d="m7 7-5 5 5 5m10-10 5 5-5 5m-3-13-4 16"/>,
  file: <><path d="M5 3h9l5 5v13H5zM14 3v5h5"/><path d="M8 12h8m-8 4h8"/></>,
  bulb: <path d="M9 18h6m-5 3h4m-2-3v-7m-2-1 2 2 2-2m-5 8v-3a7 7 0 1 1 6 0v3"/>,
  clip: <path d="m9 13 6-6a2 2 0 0 1 3 3l-8 8a4 4 0 0 1-6-6l9-9a5 5 0 0 1 7 7l-9 9"/>,
  smile: <><circle cx="12" cy="12" r="10"/><path d="M8 14a4 4 0 0 0 8 0M9 9h.01M15 9h.01"/></>,
  send: <path d="M3 3.5 22 12 3 20.5l3.4-7 8.6-1.5-8.6-1.5z" fill="currentColor" strokeWidth="1.2"/>,
  minus: <path d="M4 12h16"/>,
  square: <rect x="5" y="5" width="14" height="14" rx="1"/>,
  close: <path d="m6 6 12 12M18 6 6 18"/>,
};

export type IconName = keyof typeof paths;

export function Icon({ name, className }: { name: IconName; className?: string }) {
  return (
    <svg aria-hidden="true" className={className} width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      {paths[name]}
    </svg>
  );
}
