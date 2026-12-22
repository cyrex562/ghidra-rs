
/* WARNING: Removing unreachable block (ram,0x0025bfe4) */
/* WARNING: Removing unreachable block (ram,0x0025c03c) */

float fmaxf(float __x,float __y)

{
  if (((char)(NAN(__x) * '\x03') != '\x03') && ((char)(NAN(__y) * '\x03') != '\x03')) {
    if ((int)((uint)__y ^ (uint)__x) < 0) {
      if ((int)__x < 0) {
        __x = __y;
      }
    }
    else if ((char)((__x < __y) + (__y < __x) * '\x02' + (NAN(__x) || NAN(__y)) * '\x03') == '\x01')
    {
      __x = __y;
    }
  }
  return __x;
}

