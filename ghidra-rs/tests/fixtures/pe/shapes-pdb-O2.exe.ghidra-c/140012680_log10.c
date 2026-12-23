
double __cdecl log10(double param_1)

{
  uint uVar1;
  int iVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  
  if ((longlong)param_1 < 0x10000000000000) {
    dVar4 = 0.0;
    if ((param_1 != 0.0) || (NAN(param_1))) {
      if (-1 < (longlong)param_1) {
        uVar1 = (uint)((ulonglong)(param_1 * 18014398509481984.0) >> 0x20);
        iVar2 = -0x435;
        goto LAB_140012729;
      }
      dVar3 = param_1 - param_1;
    }
    else {
      dVar4 = param_1 * param_1;
      dVar3 = -1.0;
    }
    dVar3 = dVar3 / dVar4;
  }
  else {
    uVar1 = (uint)((ulonglong)param_1 >> 0x20);
    if (0x7fe < uVar1 >> 0x14) {
      return param_1;
    }
    iVar2 = -0x3ff;
    if ((ulonglong)param_1 >> 0x20 == 0x3ff00000 && ((ulonglong)param_1 & 0xffffffff) == 0) {
      return 0.0;
    }
LAB_140012729:
    dVar4 = (double)((ulonglong)((uVar1 + 0x95f62 & 0xfffff) + 0x3fe6a09e) << 0x20 |
                    (ulonglong)param_1 & 0xffffffff) + -1.0;
    dVar3 = dVar4 / (dVar4 + 2.0);
    dVar6 = dVar3 * dVar3;
    dVar9 = dVar6 * dVar6;
    dVar8 = dVar4 * 0.5 * dVar4;
    dVar7 = (double)((ulonglong)(dVar4 - dVar8) & 0xffffffff00000000);
    dVar5 = (double)(int)((uVar1 + 0x95f62 >> 0x14) + iVar2);
    dVar6 = (dVar6 * (((dVar9 * 0.14798198605116586 + 0.1818357216161805) * dVar9 +
                      0.2857142874366239) * dVar9 + 0.6666666666666735) +
             dVar9 * ((dVar9 * 0.15313837699209373 + 0.22222198432149784) * dVar9 +
                     0.3999999999940942) + dVar8) * dVar3 + ((dVar4 - dVar7) - dVar8);
    dVar4 = dVar5 * 0.30102999566361177;
    dVar3 = dVar4 + dVar7 * 0.4342944818781689;
    dVar3 = (dVar7 + dVar6) * 2.5082946711645275e-11 + dVar5 * 3.694239077158931e-13 +
            dVar6 * 0.4342944818781689 + (dVar4 - dVar3) + dVar7 * 0.4342944818781689 + dVar3;
  }
  return dVar3;
}

