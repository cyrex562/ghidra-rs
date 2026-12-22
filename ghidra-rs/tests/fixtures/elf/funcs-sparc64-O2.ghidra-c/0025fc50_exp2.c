
/* WARNING: Removing unreachable block (ram,0x0025fc50) */
/* WARNING: Removing unreachable block (ram,0x0025fe9c) */
/* WARNING: Removing unreachable block (ram,0x0025fd1c) */
/* WARNING: Removing unreachable block (ram,0x0025fcf0) */
/* WARNING: Removing unreachable block (ram,0x0025fcc4) */
/* WARNING: Removing unreachable block (ram,0x0025fdac) */
/* WARNING: Removing unreachable block (ram,0x0025febc) */

double exp2(double __x)

{
  longlong lVar1;
  uint uVar2;
  double dVar3;
  char cVar4;
  double local_res7e7;
  float local_res7f3;
  double local_res7f7;
  
  if ((char)(NAN(__x) * '\x03') == '\x03') {
    return NAN;
  }
  uVar2 = (uint)((ulonglong)__x >> 0x20) & 0x7fffffff;
  if (uVar2 < 0x408ff000) {
    if (uVar2 < 0x3c900000) {
      return __x + 1.0;
    }
  }
  else {
    if ((-1 < (longlong)__x) && (0x408fffff < uVar2)) {
      return __x * 8.98846567431158e+307;
    }
    if (0x7fefffff < uVar2) {
      return -1.0 / __x;
    }
    if (0x7fffffffffffffff < (ulonglong)__x) {
      if (((byte)((__x < -1075.0) + (-1075.0 < __x) * '\x02' + NAN(__x) * '\x03') < 2) ||
         (dVar3 = __x + -4503599627370496.0 + 4503599627370496.0,
         (char)((dVar3 < __x) + (__x < dVar3) * '\x02' + (NAN(dVar3) || NAN(__x)) * '\x03') != '\0')
         ) {
        local_res7f3 = (float)(-1.401298464324817e-45 / __x);
      }
      cVar4 = (__x < -1075.0) + (-1075.0 < __x) * '\x02' + NAN(__x) * '\x03';
      if (cVar4 != '\x02' && cVar4 != '\x03') {
        dVar3 = (double)fzerod();
        return dVar3;
      }
    }
  }
  local_res7e7 = __x + 26388279066624.0;
  lVar1 = (((ulonglong)*(uint *)((ulonglong)&local_res7e7 | 4) + 0x80) * 2 & 0x1fe) * 8;
  dVar3 = (__x - (local_res7e7 + -26388279066624.0)) - *(double *)(_L__anon_973091764 + lVar1 + 8);
  dVar3 = *(double *)(_L__anon_973091764 + lVar1) +
          *(double *)(_L__anon_973091764 + lVar1) * dVar3 *
          (dVar3 * (dVar3 * (dVar3 * (dVar3 * 0.0013333559164630223 + 0.009618129842126066) +
                            0.0555041086648214) + 0.2402265069591) + 0.6931471805599453);
  local_res7f7 = __x;
  FUN_00243738();
  return dVar3;
}

