
/* WARNING: Removing unreachable block (ram,0x002588bc) */
/* WARNING: Removing unreachable block (ram,0x00258b90) */
/* WARNING: Removing unreachable block (ram,0x00258974) */
/* WARNING: Removing unreachable block (ram,0x00258b80) */
/* WARNING: Removing unreachable block (ram,0x00258924) */

double log10(double __x)

{
  int iVar1;
  ulonglong uVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  char cVar9;
  
  if (0xfffffffffffff < (longlong)__x) {
    if ((ulonglong)__x < 0x7ff0000000000000) {
      uVar2 = (ulonglong)__x >> 0x20;
      iVar1 = -0x3ff;
      if ((uVar2 != 0x3ff00000) || (((ulonglong)__x & 0xffffffff) != 0)) goto LAB_002589ac;
      __x = (double)fzerod();
    }
    return __x;
  }
  dVar4 = (double)fzerod();
  cVar9 = (__x < dVar4) + (dVar4 < __x) * '\x02' + (NAN(__x) || NAN(dVar4)) * '\x03';
  if ((cVar9 != '\x01' && cVar9 != '\x02') && cVar9 != '\x03') {
    return -1.0 / (__x * __x);
  }
  if ((longlong)__x < 0) {
    return (__x - __x) / dVar4;
  }
  uVar2 = (ulonglong)(__x * 18014398509481984.0) >> 0x20;
  iVar1 = -0x435;
LAB_002589ac:
  dVar5 = (double)((uVar2 + 0x95f62 & 0xffffffff000fffff) + 0x3fe6a09e << 0x20 |
                  (ulonglong)__x & 0xffffffff) + -1.0;
  dVar3 = dVar5 * dVar5 * 0.5;
  dVar6 = dVar5 / (dVar5 + 2.0);
  dVar7 = dVar6 * dVar6;
  dVar8 = dVar7 * dVar7;
  dVar4 = (double)((ulonglong)(dVar5 - dVar3) & 0xffffffff00000000);
  dVar3 = ((dVar5 - dVar4) - dVar3) +
          dVar6 * (dVar3 + dVar8 * (dVar8 * (dVar8 * 0.15313837699209373 + 0.22222198432149784) +
                                   0.3999999999940942) +
                           dVar7 * (dVar8 * (dVar8 * (dVar8 * 0.14798198605116586 +
                                                     0.1818357216161805) + 0.2857142874366239) +
                                   0.6666666666666735));
  dVar5 = (double)((int)((uVar2 + 0x95f62 & 0xffffffff) >> 0x14) + iVar1);
  dVar7 = dVar5 * 0.30102999566361177;
  dVar6 = dVar7 + dVar4 * 0.4342944818781689;
  return dVar6 + dVar4 * 0.4342944818781689 + (dVar7 - dVar6) +
                 dVar3 * 0.4342944818781689 +
                 dVar5 * 3.694239077158931e-13 + (dVar3 + dVar4) * 2.5082946711645275e-11;
}

