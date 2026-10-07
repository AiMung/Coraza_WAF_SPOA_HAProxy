import React, { createContext, useContext, useState, useEffect } from 'react';
import { translations, getLang, setLang as saveLang } from './translations';

const LanguageContext = createContext();

export function LanguageProvider({ children }) {
  const [lang, setLangState] = useState(getLang());

  const setLanguage = (newLang) => {
    setLangState(newLang);
    saveLang(newLang);
    document.documentElement.lang = newLang;
  };

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const t = (key) => {
    return translations[lang]?.[key] || translations.vi?.[key] || key;
  };

  return (
    <LanguageContext.Provider value={{ lang, setLanguage, t }}>
      {children}
    </LanguageContext.Provider>
  );
}

export function useLanguage() {
  const context = useContext(LanguageContext);
  if (!context) {
    // Fallback if not inside provider
    const fallbackLang = getLang();
    return {
      lang: fallbackLang,
      setLanguage: saveLang,
      t: (key) => translations[fallbackLang]?.[key] || key,
    };
  }
  return context;
}
