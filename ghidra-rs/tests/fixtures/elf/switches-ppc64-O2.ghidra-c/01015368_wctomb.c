
wchar_t wctomb(char *s,wchar_t wc)

{
  wchar_t wVar1;
  
  if (s == (char *)0x0) {
    wVar1 = L'\0';
  }
  else {
    wVar1 = FUN_010153cc(s,(long)wc,0);
  }
  return wVar1;
}

