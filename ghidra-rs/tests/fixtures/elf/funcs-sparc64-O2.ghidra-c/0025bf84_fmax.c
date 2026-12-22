
/* WARNING: Removing unreachable block (ram,0x0025bf84) */
/* WARNING: Removing unreachable block (ram,0x0025bfdc) */

double fmax(double __x,double __y)

{
  double dVar1;
  
  if ((char)(NAN(__x) * '\x03') != '\x03') {
    dVar1 = __x;
    if ((char)(NAN(__y) * '\x03') != '\x03') {
      if ((longlong)((ulonglong)__y ^ (ulonglong)__x) < 0) {
        dVar1 = __x;
        if ((longlong)__x < 0) {
          dVar1 = __y;
        }
      }
      else {
        dVar1 = __x;
        if ((char)((__x < __y) + (__y < __x) * '\x02' + (NAN(__x) || NAN(__y)) * '\x03') == '\x01')
        {
          dVar1 = __y;
        }
      }
    }
    __y = dVar1;
  }
  return __y;
}

