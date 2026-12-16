import { Languages, LogIn, LogOut, Mail, Moon, Settings, Sun } from 'lucide-react';
import { useI18n } from '../i18n/I18nProvider';
import { usePreferences } from '../preferences/PreferencesProvider';
import { FolderMark } from './FolderMark';

const DEFAULT_REPO_URL = 'https://github.com/chius-cc/ilist';
const DEFAULT_CONTACT_EMAIL = 'contact@chius.cc';

interface AppHeaderProps {
  admin: boolean;
  username?: string;
  onHome(): void;
  onStorage(): void;
  onSignIn(): void;
  onSignOut(): void | Promise<void>;
  showSessionActions?: boolean;
}

function GitHubIcon() {
  return (
    <svg aria-hidden="true" width={17} height={17} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round">
      <path d="M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4" />
      <path d="M9 18c-4.51 2-5-2-7-2" />
    </svg>
  );
}

export function AppHeader({ admin, username, onHome, onStorage, onSignIn, onSignOut, showSessionActions = true }: AppHeaderProps) {
  const repoUrl = import.meta.env.VITE_REPO_URL || DEFAULT_REPO_URL;
  const contactEmail = import.meta.env.VITE_CONTACT_EMAIL || DEFAULT_CONTACT_EMAIL;
  const { resolvedTheme, updatePreferences } = usePreferences();
  const { locale, t } = useI18n();
  const dark = resolvedTheme === 'dark';

  const changeLanguage = () => {
    updatePreferences({ locale: locale === 'en' ? 'zh-CN' : 'en' });
  };

  const changeTheme = () => {
    updatePreferences({ theme: dark ? 'light' : 'dark' });
  };

  const signOut = async () => {
    try {
      await onSignOut();
    } catch {
      // The session hook retains the error while the shell remains usable.
    }
  };

  return (
    <header className="siteHeader">
      <div className="headerInner">
        <button className="siteName" type="button" onClick={onHome} aria-label={t('shell.openRoot')} title={t('shell.openRoot')}>
          <FolderMark />
          <span>iList</span>
        </button>
        <div className="headerControls">
          <a className="headerControl" href={repoUrl} target="_blank" rel="noreferrer" aria-label={t('shell.openGitHub')} title={t('shell.openGitHub')}>
            <GitHubIcon />
          </a>
          <a className="headerControl" href={`mailto:${contactEmail}`} aria-label={t('shell.contactEmail', { email: contactEmail })} title={t('shell.contactEmail', { email: contactEmail })}>
            <Mail aria-hidden="true" size={17} />
          </a>
          <button className="headerControl languageControl" type="button" onClick={changeLanguage} aria-label={t('shell.changeLanguage')} title={t('shell.changeLanguage')}>
            <Languages aria-hidden="true" size={17} />
            <span>{t('shell.localeLabel')}</span>
          </button>
          <button className="headerControl" type="button" onClick={changeTheme} aria-label={t('shell.changeTheme')} title={t('shell.changeTheme')}>
            {dark ? <Sun aria-hidden="true" size={17} /> : <Moon aria-hidden="true" size={17} />}
          </button>
          {showSessionActions && admin ? (
            <>
              <button className="headerControl" type="button" onClick={onStorage} aria-label={t('shell.storageSettings')} title={t('shell.storageSettings')}>
                <Settings aria-hidden="true" size={17} />
              </button>
              <span className="sessionIndicator">{username || t('shell.admin')}</span>
              <button className="headerControl" type="button" onClick={() => void signOut()} aria-label={t('nav.signOut')} title={t('nav.signOut')}>
                <LogOut aria-hidden="true" size={17} />
              </button>
            </>
          ) : showSessionActions ? (
            <button className="headerControl" type="button" onClick={onSignIn} aria-label={t('nav.signIn')} title={t('nav.signIn')}>
              <LogIn aria-hidden="true" size={17} />
            </button>
          ) : null}
        </div>
      </div>
    </header>
  );
}
