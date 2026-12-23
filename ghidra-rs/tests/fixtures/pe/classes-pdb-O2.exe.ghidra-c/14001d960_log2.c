
double __cdecl log2(double param_1)

{
  uint uVar1;
  int iVar2;
  double dVar3;
  double dVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  
  if ((longlong)param_1 < 0x10000000000000) {
    dVar4 = 0.0;
    if ((param_1 != 0.0) || (NAN(param_1))) {
      if (-1 < (longlong)param_1) {
        uVar1 = (uint)((ulonglong)(param_1 * 18014398509481984.0) >> 0x20);
        iVar2 = -0x435;
        goto LAB_14001da09;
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
LAB_14001da09:
    dVar4 = (double)((ulonglong)((uVar1 + 0x95f62 & 0xfffff) + 0x3fe6a09e) << 0x20 |
                    (ulonglong)param_1 & 0xffffffff) + -1.0;
    dVar5 = dVar4 / (dVar4 + 2.0);
    dVar6 = dVar5 * dVar5;
    dVar7 = dVar6 * dVar6;
    dVar3 = dVar4 * 0.5 * dVar4;
    dVar8 = (double)((ulonglong)(dVar4 - dVar3) & 0xffffffff00000000);
    dVar5 = (dVar6 * (((dVar7 * 0.14798198605116586 + 0.1818357216161805) * dVar7 +
                      0.2857142874366239) * dVar7 + 0.6666666666666735) +
             dVar7 * ((dVar7 * 0.15313837699209373 + 0.22222198432149784) * dVar7 +
                     0.3999999999940942) + dVar3) * dVar5 + ((dVar4 - dVar8) - dVar3);
    dVar4 = (double)(int)((uVar1 + 0x95f62 >> 0x14) + iVar2);
    dVar3 = dVar4 + dVar8 * 1.4426950407214463;
    dVar3 = dVar5 * 1.4426950407214463 + (dVar8 + dVar5) * 1.6751713164886512e-10 +
            (dVar4 - dVar3) + dVar8 * 1.4426950407214463 + dVar3;
  }
  return dVar3;
}

