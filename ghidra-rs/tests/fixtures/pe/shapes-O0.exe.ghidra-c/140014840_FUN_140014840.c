
double FUN_140014840(double param_1)

{
  longlong lVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  double dVar8;
  undefined1 in_XMM0 [16];
  
  uVar5 = (longlong)param_1 * 2;
  dVar8 = in_XMM0._0_8_;
  if (uVar5 == 0) {
LAB_14001487e:
    return (dVar8 * param_1) / (dVar8 * param_1);
  }
  uVar2 = in_XMM0._4_4_ >> 0x14 & 0x7ff;
  uVar3 = (ulonglong)uVar2;
  if (uVar2 == 0x7ff || NAN(param_1)) goto LAB_14001487e;
  if ((ulonglong)((longlong)dVar8 * 2) <= uVar5) {
    if ((longlong)dVar8 * 2 != uVar5) {
      return dVar8;
    }
    goto LAB_1400149a5;
  }
  uVar7 = (uint)((ulonglong)param_1 >> 0x34) & 0x7ff;
  if (uVar2 == 0) {
    uVar3 = 0;
    for (lVar1 = (longlong)dVar8 << 0xc; -1 < lVar1; lVar1 = lVar1 * 2) {
      uVar3 = (ulonglong)((int)uVar3 - 1);
    }
    uVar5 = (longlong)dVar8 << (1U - (char)uVar3 & 0x3f);
    if (uVar7 != 0) goto LAB_1400148bc;
LAB_1400148f7:
    uVar7 = 0;
    for (lVar1 = (longlong)param_1 << 0xc; -1 < lVar1; lVar1 = lVar1 * 2) {
      uVar7 = uVar7 - 1;
    }
    uVar4 = (longlong)param_1 << (1U - (char)uVar7 & 0x3f);
    if ((int)uVar3 <= (int)uVar7) goto LAB_140014926;
LAB_14001493b:
    do {
      uVar6 = uVar5 - uVar4;
      if ((-1 < (longlong)uVar6) && (uVar5 = uVar6, uVar6 == 0)) goto LAB_1400149a5;
      uVar5 = uVar5 * 2;
      uVar2 = (int)uVar3 - 1;
      uVar3 = (ulonglong)uVar2;
    } while ((int)uVar7 < (int)uVar2);
    uVar3 = (ulonglong)uVar7;
    uVar4 = uVar5 - uVar4;
  }
  else {
    uVar5 = (ulonglong)dVar8 & 0xfffffffffffff | 0x10000000000000;
    if (uVar7 == 0) goto LAB_1400148f7;
LAB_1400148bc:
    uVar4 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
    if ((int)uVar7 < (int)uVar3) goto LAB_14001493b;
LAB_140014926:
    uVar4 = uVar5 - uVar4;
  }
  if (((longlong)uVar4 < 0) || (uVar5 = uVar4, uVar4 != 0)) {
    uVar4 = uVar5;
    if (uVar5 < 0x10000000000000) {
      do {
        uVar5 = uVar4 * 2;
        uVar2 = (int)uVar3 - 1;
        uVar3 = (ulonglong)uVar2;
        uVar6 = uVar4 >> 0x33;
        uVar4 = uVar5;
      } while (uVar6 == 0);
    }
    else {
      uVar2 = (uint)uVar3;
    }
    if ((int)uVar2 < 1) {
      return (double)(uVar5 >> (1U - (char)uVar3 & 0x3f) | (ulonglong)dVar8 & 0x8000000000000000);
    }
    return (double)(uVar3 << 0x34 | uVar5 + 0xfff0000000000000 |
                   (ulonglong)dVar8 & 0x8000000000000000);
  }
LAB_1400149a5:
  return dVar8 * 0.0;
}

