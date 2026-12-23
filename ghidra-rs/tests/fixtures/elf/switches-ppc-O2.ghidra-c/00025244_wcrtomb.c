
size_t wcrtomb(char *s,wchar_t wc,mbstate_t_conflict *st)

{
  int unaff__r2;
  int *piVar1;
  byte bVar2;
  size_t sVar3;
  
  sVar3 = 1;
  if (s == (char *)0x0) {
    return 1;
  }
  bVar2 = (byte)wc;
  if ((uint)wc < 0x80) {
LAB_0002526c:
    *s = bVar2;
  }
  else {
    if (**(int **)(unaff__r2 + -0x7018) == 0) {
      if ((wc & 0xffffff80U) == 0xdf80) goto LAB_0002526c;
    }
    else {
      if ((uint)wc < 0x800) {
        *s = (byte)((uint)wc >> 6) | 0xc0;
        s[1] = bVar2 & 0x3f | 0x80;
        return 2;
      }
      if (((uint)wc < 0xd800) || ((wc & 0xffffe000U) == 0xe000)) {
        *s = (byte)((uint)wc >> 0xc) | 0xe0;
        s[1] = (byte)((uint)wc >> 6) & 0x3f | 0x80;
        s[2] = bVar2 & 0x3f | 0x80;
        return 3;
      }
      if ((wc - 0x10000U & 0xfff00000) == 0) {
        *s = (byte)((uint)wc >> 0x12) | 0xf0;
        s[1] = (byte)((uint)wc >> 0xc) & 0x3f | 0x80;
        s[2] = (byte)((uint)wc >> 6) & 0x3f | 0x80;
        s[3] = bVar2 & 0x3f | 0x80;
        return 4;
      }
    }
    piVar1 = __errno_location();
    *piVar1 = 0x54;
    sVar3 = 0xffffffff;
  }
  return sVar3;
}

