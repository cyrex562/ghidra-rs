
int wctomb(char *s,wchar_t wc)

{
  size_t sVar1;
  
  if (s == (char *)0x0) {
    sVar1 = 0;
  }
  else {
    sVar1 = wcrtomb(s,wc,(mbstate_t_conflict *)0x0);
  }
  return sVar1;
}

