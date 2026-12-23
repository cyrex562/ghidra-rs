
double fmod_f64(double param_1,double param_2)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  int iVar6;
  ulonglong uVar7;
  double dVar8;
  
  uVar4 = (longlong)param_2 * 2;
  if ((uVar4 == 0) || (NAN(param_2))) {
LAB_140012248:
    return (param_1 * param_2) / (param_1 * param_2);
  }
  uVar3 = (ulonglong)param_1 >> 0x34 & 0x7ff;
  if ((int)uVar3 == 0x7ff) goto LAB_140012248;
  if ((ulonglong)((longlong)param_1 * 2) <= uVar4) {
    dVar8 = param_1 * 0.0;
    if ((longlong)param_1 * 2 != uVar4) {
      dVar8 = param_1;
    }
    return dVar8;
  }
  uVar4 = (ulonglong)param_2 >> 0x34 & 0x7ff;
  iVar6 = (int)uVar4;
  if ((int)uVar3 == 0) {
    uVar3 = 0;
    uVar5 = ((ulonglong)param_1 & 0xfffffffffffff) >> 0x33;
    uVar7 = (longlong)param_1 << 0xc;
    while (uVar5 == 0) {
      uVar3 = (ulonglong)((int)uVar3 - 1);
      uVar5 = (uVar7 & 0x7fffffffffffffff) >> 0x3e;
      uVar7 = uVar7 << 1;
    }
    uVar5 = (longlong)param_1 << ((ulonglong)(1 - (int)uVar3) & 0x3f);
    if (iVar6 == 0) goto LAB_140012294;
LAB_14001222c:
    uVar7 = (ulonglong)param_2 & 0xfffffffffffff | 0x10000000000000;
    if (iVar6 < (int)uVar3) {
LAB_1400122d4:
      do {
        uVar2 = uVar5 - uVar7;
        if ((-1 < (longlong)uVar2) && (uVar5 = uVar2, uVar2 == 0)) goto LAB_14001234c;
        uVar1 = (int)uVar3 - 1;
        uVar3 = (ulonglong)uVar1;
        uVar5 = uVar5 * 2;
      } while ((int)uVar4 < (int)uVar1);
      uVar7 = uVar5 - uVar7;
      uVar3 = uVar4;
      goto joined_r0x0001400122f0;
    }
  }
  else {
    uVar5 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
    if (iVar6 != 0) goto LAB_14001222c;
LAB_140012294:
    uVar4 = 0;
    uVar7 = ((ulonglong)param_2 & 0xfffffffffffff) >> 0x33;
    uVar2 = (longlong)param_2 << 0xc;
    while (iVar6 = (int)uVar4, uVar7 == 0) {
      uVar4 = (ulonglong)(iVar6 - 1);
      uVar7 = (uVar2 & 0x7fffffffffffffff) >> 0x3e;
      uVar2 = uVar2 << 1;
    }
    uVar7 = (longlong)param_2 << ((ulonglong)(1 - iVar6) & 0x3f);
    if (iVar6 < (int)uVar3) goto LAB_1400122d4;
  }
  uVar7 = uVar5 - uVar7;
joined_r0x0001400122f0:
  if (((longlong)uVar7 < 0) || (uVar5 = uVar7, uVar7 != 0)) {
    uVar4 = uVar5 >> 0x34;
    while (iVar6 = (int)uVar3, uVar4 == 0) {
      uVar3 = (ulonglong)(iVar6 - 1);
      uVar4 = uVar5 >> 0x33;
      uVar5 = uVar5 << 1;
    }
    uVar4 = uVar5 + 0xfff0000000000000 | uVar3 << 0x34;
    if (iVar6 < 1) {
      uVar4 = uVar5 >> ((ulonglong)(1 - iVar6) & 0x3f);
    }
    return (double)(uVar4 | (ulonglong)param_1 & 0x8000000000000000);
  }
LAB_14001234c:
  return param_1 * 0.0;
}

