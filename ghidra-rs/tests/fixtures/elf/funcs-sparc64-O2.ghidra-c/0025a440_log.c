
/* WARNING: Removing unreachable block (ram,0x0025a440) */
/* WARNING: Removing unreachable block (ram,0x0025a84c) */
/* WARNING: Removing unreachable block (ram,0x0025a7a4) */
/* WARNING: Removing unreachable block (ram,0x0025a61c) */
/* WARNING: Removing unreachable block (ram,0x0025a7d4) */
/* WARNING: Removing unreachable block (ram,0x0025a858) */

double log(double __x)

{
  ulonglong uVar1;
  ulonglong uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  char cVar9;
  
  if ((longlong)__x + 0xc012000000000000U < 0x3090000000000) {
    if (__x == 1.0) {
      dVar3 = (double)fzerod();
      return dVar3;
    }
    dVar3 = __x + -1.0;
    dVar5 = dVar3 * dVar3;
    dVar7 = dVar3 * dVar5;
    dVar4 = (dVar3 + dVar3 * 134217728.0) - dVar3 * 134217728.0;
    dVar6 = dVar4 * dVar4 * -0.5;
    dVar8 = dVar3 + dVar6;
    return dVar8 + dVar7 * (dVar3 * -0.24999999999998432 + 0.3333333333333352 +
                            dVar5 * 0.19999999999320328 +
                           dVar7 * (dVar3 * 0.14285715076560868 + -0.16666666669929706 +
                                    dVar5 * -0.12499997863982555 +
                                   dVar7 * (dVar3 * -0.10000486757818193 + 0.11110712032936046 +
                                            dVar5 * 0.09181994006195467 +
                                           dVar7 * -0.08328363062289341))) +
                   dVar6 + (dVar3 - dVar8) + (dVar3 + dVar4) * (dVar3 - dVar4) * -0.5;
  }
  if ((longlong)__x + 0x8010000000000000U < 0x8020000000000000) {
    dVar3 = (double)fzerod();
    cVar9 = (__x < dVar3) + (dVar3 < __x) * '\x02' + (NAN(__x) || NAN(dVar3)) * '\x03';
    if ((cVar9 != '\x01' && cVar9 != '\x02') && cVar9 != '\x03') {
      return -1.0 / (__x * __x);
    }
    if (__x == INFINITY) {
      return INFINITY;
    }
    if (((longlong)__x < 0) || (((ulonglong)__x & 0x7ff0000000000000) == 0x7ff0000000000000)) {
      return (__x - __x) / dVar3;
    }
    __x = (double)((longlong)(__x * 4503599627370496.0) + -0x340000000000000);
  }
  uVar2 = (longlong)__x + 0xc01a000000000000;
  uVar1 = uVar2 >> 0x29 & 0x7f0;
  dVar3 = *(double *)(_L__anon_973088738 + uVar1) *
          (((double)((longlong)__x - (uVar2 & 0xfff0000000000000)) -
           *(double *)(_L__anon_973089383 + uVar1)) - *(double *)(_L__anon_973089383 + uVar1 + 8));
  dVar5 = (double)((int)((uVar2 >> 0x34) << 0x14) >> 0x14);
  dVar4 = *(double *)(_L__anon_973088738 + uVar1 + 8) + dVar5 * 0.6931471805598903;
  dVar6 = dVar4 + dVar3;
  dVar7 = dVar3 * dVar3;
  return dVar6 + dVar5 * 5.497923018708371e-14 + dVar3 + (dVar4 - dVar6) +
                 dVar7 * -0.5000000000000001 +
                 dVar3 * dVar7 *
                 (dVar3 * -0.2499999999622955 + 0.33333333331825593 +
                 dVar7 * (dVar3 * -0.16667054827627667 + 0.20000304511814496));
}

