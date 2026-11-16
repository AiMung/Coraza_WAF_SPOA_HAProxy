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

  const t = (key, fallback) => {
    if (translations[lang]?.[key] !== undefined) return translations[lang][key];
    if (translations.vi?.[key] !== undefined) return translations.vi[key];
    if (fallback !== undefined) return fallback;
    return key;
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
      t: (key, fallback) => {
        if (translations[fallbackLang]?.[key] !== undefined) return translations[fallbackLang][key];
        if (translations.vi?.[key] !== undefined) return translations.vi[key];
        if (fallback !== undefined) return fallback;
        return key;
      },
    };
  }
  return context;
}
