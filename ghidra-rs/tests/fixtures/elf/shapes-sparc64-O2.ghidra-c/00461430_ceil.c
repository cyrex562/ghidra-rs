
/* WARNING: Removing unreachable block (ram,0x00461430) */
/* WARNING: Removing unreachable block (ram,0x004614f8) */
/* WARNING: Removing unreachable block (ram,0x004614d0) */

double ceil(double __x)

{
  ulonglong uVar1;
  double dVar2;
  double dVar3;
  char cVar4;
  
  dVar2 = (double)fzerod();
  if (((char)((__x < dVar2) + (dVar2 < __x) * '\x02' + (NAN(__x) || NAN(dVar2)) * '\x03') != '\0')
     && (uVar1 = (ulonglong)__x >> 0x34 & 0x7ff, uVar1 < 0x433)) {
    dVar3 = __x + -4503599627370496.0 + 4503599627370496.0;
    if ((ulonglong)__x < 0x8000000000000000) {
      dVar3 = __x + 4503599627370496.0 + -4503599627370496.0;
    }
    dVar3 = dVar3 - __x;
    if (uVar1 < 0x3ff) {
      dVar2 = -dVar2;
      if ((ulonglong)__x < 0x8000000000000000) {
        dVar2 = 1.0;
      }
      return dVar2;
    }
    cVar4 = (dVar3 < dVar2) + (dVar2 < dVar3) * '\x02' + (NAN(dVar3) || NAN(dVar2)) * '\x03';
    __x = __x + dVar3;
    if ((cVar4 != '\0' && cVar4 != '\x02') && cVar4 != '\x03') {
      __x = __x + 1.0;
    }
  }
  return __x;
}

