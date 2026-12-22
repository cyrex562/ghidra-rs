
/* WARNING: Removing unreachable block (ram,0x00256af4) */
/* WARNING: Removing unreachable block (ram,0x00256d9c) */
/* WARNING: Removing unreachable block (ram,0x00256bac) */
/* WARNING: Removing unreachable block (ram,0x00256d8c) */
/* WARNING: Removing unreachable block (ram,0x00256b5c) */

double log2(double __x)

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
      if ((uVar2 != 0x3ff00000) || (((ulonglong)__x & 0xffffffff) != 0)) goto LAB_00256be4;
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
LAB_00256be4:
  dVar3 = (double)((uVar2 + 0x95f62 & 0xffffffff000fffff) + 0x3fe6a09e << 0x20 |
                  (ulonglong)__x & 0xffffffff) + -1.0;
  dVar5 = dVar3 * dVar3 * 0.5;
  dVar6 = dVar3 / (dVar3 + 2.0);
  dVar7 = dVar6 * dVar6;
  dVar8 = dVar7 * dVar7;
  dVar4 = (double)((ulonglong)(dVar3 - dVar5) & 0xffffffff00000000);
  dVar3 = ((dVar3 - dVar4) - dVar5) +
          dVar6 * (dVar5 + dVar8 * (dVar8 * (dVar8 * 0.15313837699209373 + 0.22222198432149784) +
                                   0.3999999999940942) +
                           dVar7 * (dVar8 * (dVar8 * (dVar8 * 0.14798198605116586 +
                                                     0.1818357216161805) + 0.2857142874366239) +
                                   0.6666666666666735));
  dVar5 = (double)((int)((uVar2 + 0x95f62 & 0xffffffff) >> 0x14) + iVar1);
  dVar6 = dVar4 * 1.4426950407214463 + dVar5;
  return dVar6 + dVar4 * 1.4426950407214463 + (dVar5 - dVar6) +
                 dVar3 * 1.4426950407214463 + (dVar3 + dVar4) * 1.6751713164886512e-10;
}

