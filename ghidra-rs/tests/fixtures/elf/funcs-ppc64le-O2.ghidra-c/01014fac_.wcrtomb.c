
size_t _wcrtomb(char *s,wchar_t wc,mbstate_t *st)

{
  int *piVar1;
  byte bVar2;
  size_t sVar3;
  long in_r13;
  
                    /* local function entry for global function wcrtomb at {@address 01014fa4} */
  sVar3 = 1;
  if (s != (char *)0x0) {
    bVar2 = (byte)wc;
    if ((uint)wc < 0x80) {
      *s = bVar2;
    }
    else {
      if (**(long **)(in_r13 + -0x7030) == 0) {
        if ((wc & 0xffffff80U) == 0xdf80) {
          *s = bVar2;
          return 1;
        }
      }
      else {
        if ((uint)wc < 0x800) {
          *s = (byte)((uint)wc >> 6) | 0xc0;
          s[1] = bVar2 & 0x3f | 0x80;
          return 2;
        }
        if (((uint)wc < 0xd800) || ((wc & 0xffffe000U) == 0xe000)) {
          s[1] = (byte)((uint)wc >> 6) & 0x3f | 0x80;
          s[2] = bVar2 & 0x3f | 0x80;
          *s = (byte)((uint)wc >> 0xc) | 0xe0;
          return 3;
        }
        if (((long)wc - 0x10000U & 0xfff00000) == 0) {
          s[1] = (byte)((uint)wc >> 0xc) & 0x3f | 0x80;
          s[2] = (byte)((uint)wc >> 6) & 0x3f | 0x80;
          s[3] = bVar2 & 0x3f | 0x80;
          *s = (byte)((uint)wc >> 0x12) | 0xf0;
          return 4;
        }
      }
      piVar1 = __errno_location();
      sVar3 = 0xffffffffffffffff;
      *piVar1 = 0x54;
    }
  }
  return sVar3;
}

