
/* WARNING: Removing unreachable block (ram,0x0045eab4) */
/* WARNING: Removing unreachable block (ram,0x0045eb0c) */
/* WARNING: Removing unreachable block (ram,0x0045eb00) */
/* WARNING: Removing unreachable block (ram,0x0045eb18) */

double fmin(double __x,double __y)

{
  if ((char)(NAN(__x) * '\x03') != '\x03') {
    if ((char)(NAN(__y) * '\x03') == '\x03') {
      return __x;
    }
    if ((longlong)((ulonglong)__y ^ (ulonglong)__x) < 0) {
      if ((longlong)__x < 0) {
        __y = __x;
      }
      return __y;
    }
    if ((char)((__x < __y) + (__y < __x) * '\x02' + (NAN(__x) || NAN(__y)) * '\x03') == '\x01') {
      __y = __x;
    }
  }
  return __y;
}

