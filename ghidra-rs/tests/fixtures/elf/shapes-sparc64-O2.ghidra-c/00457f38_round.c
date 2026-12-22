
/* WARNING: Removing unreachable block (ram,0x00457f38) */
/* WARNING: Removing unreachable block (ram,0x00458024) */
/* WARNING: Removing unreachable block (ram,0x00457f94) */

double round(double __x)

{
  ulonglong uVar1;
  double dVar2;
  double dVar3;
  byte bVar4;
  char cVar5;
  
  uVar1 = (ulonglong)__x >> 0x34 & 0x7ff;
  dVar3 = __x;
  if (uVar1 < 0x433) {
    dVar3 = ABS(__x);
    if (uVar1 < 0x3fe) {
      dVar3 = (double)fzerod();
      return __x * dVar3;
    }
    dVar2 = (dVar3 + 4503599627370496.0 + -4503599627370496.0) - dVar3;
    bVar4 = (dVar2 < 0.5) + (0.5 < dVar2) * '\x02' + NAN(dVar2) * '\x03';
    if (bVar4 < 2 || bVar4 == 3) {
      cVar5 = (dVar2 < -0.5) + (-0.5 < dVar2) * '\x02' + NAN(dVar2) * '\x03';
      dVar3 = dVar3 + dVar2;
      if (cVar5 != '\x02' && cVar5 != '\x03') {
        dVar3 = dVar3 + 1.0;
      }
    }
    else {
      dVar3 = dVar3 + dVar2 + -1.0;
    }
    if ((longlong)__x < 0) {
      dVar3 = -dVar3;
    }
  }
  return dVar3;
}

