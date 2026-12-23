
wchar_t _wctomb(char *s,wchar_t wc)

{
  wchar_t wVar1;
  size_t sVar2;
  
                    /* local function entry for global function wctomb at {@address 01015378} */
  if (s == (char *)0x0) {
    wVar1 = L'\0';
  }
  else {
    sVar2 = _wcrtomb(s,wc,(mbstate_t *)0x0);
    wVar1 = (wchar_t)sVar2;
  }
  return wVar1;
}

