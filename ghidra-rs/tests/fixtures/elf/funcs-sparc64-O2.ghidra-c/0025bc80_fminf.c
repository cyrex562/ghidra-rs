
/* WARNING: Removing unreachable block (ram,0x0025bc80) */
/* WARNING: Removing unreachable block (ram,0x0025bcd8) */
/* WARNING: Removing unreachable block (ram,0x0025bcc8) */
/* WARNING: Removing unreachable block (ram,0x0025bce4) */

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

