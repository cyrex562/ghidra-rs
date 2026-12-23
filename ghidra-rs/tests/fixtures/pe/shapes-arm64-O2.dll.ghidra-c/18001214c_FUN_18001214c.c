
float FUN_18001214c(float param_1,float param_2)

{
  int iVar1;
  uint uVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  float fVar8;
  
  uVar6 = (int)param_2 * 2;
  if (((uVar6 == 0) || (NAN(param_2))) || (uVar4 = (uint)param_1 >> 0x17 & 0xff, uVar4 == 0xff)) {
    return (param_1 * param_2) / (param_1 * param_2);
  }
  if ((uint)((int)param_1 * 2) <= uVar6) {
    fVar8 = param_1 * 0.0;
    if ((int)param_1 * 2 != uVar6) {
      fVar8 = param_1;
    }
    return fVar8;
  }
  uVar6 = (uint)param_2 >> 0x17 & 0xff;
  if (uVar4 == 0) {
    uVar4 = 0;
    for (iVar1 = (int)param_1 << 9; -1 < iVar1; iVar1 = iVar1 << 1) {
      uVar4 = uVar4 - 1;
    }
    uVar5 = (int)param_1 << (ulonglong)(1 - uVar4 & 0x1f);
    if (uVar6 == 0) goto LAB_180012200;
LAB_180012198:
    uVar7 = (uint)param_2 & 0x7fffff | 0x800000;
    if ((int)uVar6 < (int)uVar4) {
LAB_180012240:
      do {
        uVar2 = uVar5 - uVar7;
        if ((-1 < (int)uVar2) && (uVar5 = uVar2, uVar2 == 0)) goto LAB_1800122b0;
        uVar4 = uVar4 - 1;
        uVar5 = uVar5 * 2;
      } while ((int)uVar6 < (int)uVar4);
      uVar7 = uVar5 - uVar7;
      uVar4 = uVar6;
      goto joined_r0x00018001225c;
    }
  }
  else {
    uVar5 = (uint)param_1 & 0x7fffff | 0x800000;
    if (uVar6 != 0) goto LAB_180012198;
LAB_180012200:
    uVar6 = 0;
    for (iVar1 = (int)param_2 << 9; -1 < iVar1; iVar1 = iVar1 << 1) {
      uVar6 = uVar6 - 1;
    }
    uVar7 = (int)param_2 << (ulonglong)(1 - uVar6 & 0x1f);
    if ((int)uVar6 < (int)uVar4) goto LAB_180012240;
  }
  uVar7 = uVar5 - uVar7;
joined_r0x00018001225c:
  if (((int)uVar7 < 0) || (uVar5 = uVar7, uVar7 != 0)) {
    if (uVar5 >> 0x17 == 0) {
      do {
        bVar3 = uVar5 < 0x400000;
        uVar5 = uVar5 << 1;
        uVar4 = uVar4 - 1;
      } while (bVar3);
    }
    uVar6 = uVar5 - 0x800000 | uVar4 << 0x17;
    if ((int)uVar4 < 1) {
      uVar6 = uVar5 >> (ulonglong)(1 - uVar4 & 0x1f);
    }
    return (float)(uVar6 | (uint)param_1 & 0x80000000);
  }
LAB_1800122b0:
  return param_1 * 0.0;
}

