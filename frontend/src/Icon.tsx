const paths = {
  chat: <><path d="M21 15a2 2 0 0 1-2 2H9l-5 4v-4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h15a2 2 0 0 1 2 2z"/><path d="M7 9h9M7 13h6"/></>,
  folder: <path d="M3 6a2 2 0 0 1 2-2h4l3 3h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>,
  shield: <path d="M12 2 4 5v6c0 5 3 8 8 11 5-3 8-6 8-11V5l-8-3Zm-3 10 2 2 4-4"/>,
  profile: <><circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/></>,
  settings: <><path d="M4 6h16M4 12h16M4 18h16"/><path d="M8 4v4m7 2v4m-5 2v4"/></>,
  text: <path d="M4 6h16M4 10h12M4 14h16M4 18h9"/>,
  chevron: <path d="m9 6 6 6-6 6"/>,
  code: <path d="m7 7-5 5 5 5m10-10 5 5-5 5m-3-13-4 16"/>,
  file: <><path d="M5 3h9l5 5v13H5zM14 3v5h5"/><path d="M8 12h8m-8 4h8"/></>,
  bulb: <path d="M9 18h6m-5 3h4m-2-3v-7m-2-1 2 2 2-2m-5 8v-3a7 7 0 1 1 6 0v3"/>,
  clip: <path d="m9 13 6-6a2 2 0 0 1 3 3l-8 8a4 4 0 0 1-6-6l9-9a5 5 0 0 1 7 7l-9 9"/>,
  smile: <><circle cx="12" cy="12" r="10"/><path d="M8 14a4 4 0 0 0 8 0M9 9h.01M15 9h.01"/></>,
  send: <path d="M12 19V5M6 11l6-6 6 6"/>,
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
