
/* WARNING: Removing unreachable block (ram,0x0045eb20) */
/* WARNING: Removing unreachable block (ram,0x0045eb78) */
/* WARNING: Removing unreachable block (ram,0x0045eb68) */
/* WARNING: Removing unreachable block (ram,0x0045eb84) */

float fminf(float __x,float __y)

{
  if ((char)(NAN(__x) * '\x03') != '\x03') {
    if ((char)(NAN(__y) * '\x03') == '\x03') {
      return __x;
    }
    if ((int)((uint)__y ^ (uint)__x) < 0) {
      return __x;
    }
  }
  return __x;
}

