
ulonglong FUN_140014840(float param_1)

{
  float fVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  undefined1 in_XMM0 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  
  uVar7 = (int)param_1 * 2;
  auVar9._4_12_ = in_XMM0._4_12_;
  fVar1 = in_XMM0._0_4_;
  if ((uVar7 == 0) || (uVar4 = (uint)fVar1 >> 0x17 & 0xff, uVar4 == 0xff || NAN(param_1))) {
    auVar9._0_4_ = (fVar1 * param_1) / (fVar1 * param_1);
    return auVar9._0_8_;
  }
  if ((uint)((int)fVar1 * 2) <= uVar7) {
    if ((int)fVar1 * 2 != uVar7) {
      return in_XMM0._0_8_;
    }
    goto LAB_1400149a1;
  }
  uVar7 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar4 == 0) {
    uVar4 = 0;
    for (iVar2 = (int)fVar1 << 9; -1 < iVar2; iVar2 = iVar2 * 2) {
      uVar4 = uVar4 - 1;
    }
    uVar6 = (int)fVar1 << (1U - (char)uVar4 & 0x1f);
    if (uVar7 != 0) goto LAB_1400148ae;
LAB_1400148f6:
    uVar7 = 0;
    for (iVar2 = (int)param_1 << 9; -1 < iVar2; iVar2 = iVar2 * 2) {
      uVar7 = uVar7 - 1;
    }
    uVar5 = (int)param_1 << (1U - (char)uVar7 & 0x1f);
    if ((int)uVar4 <= (int)uVar7) goto LAB_140014925;
LAB_14001493b:
    do {
      uVar3 = uVar6 - uVar5;
      if ((-1 < (int)uVar3) && (uVar6 = uVar3, uVar3 == 0)) goto LAB_1400149a1;
      uVar6 = uVar6 * 2;
      uVar4 = uVar4 - 1;
    } while ((int)uVar7 < (int)uVar4);
    uVar5 = uVar6 - uVar5;
    uVar4 = uVar7;
  }
  else {
    uVar6 = (uint)fVar1 & 0x7fffff | 0x800000;
    if (uVar7 == 0) goto LAB_1400148f6;
LAB_1400148ae:
    uVar5 = (uint)param_1 & 0x7fffff | 0x800000;
    if ((int)uVar7 < (int)uVar4) goto LAB_14001493b;
LAB_140014925:
    uVar5 = uVar6 - uVar5;
  }
  if (((int)uVar5 < 0) || (uVar6 = uVar5, uVar5 != 0)) {
    uVar7 = uVar6;
    if (uVar6 < 0x800000) {
      do {
        uVar7 = uVar6 * 2;
        uVar4 = uVar4 - 1;
        bVar8 = uVar6 < 0x400000;
        uVar6 = uVar7;
      } while (bVar8);
    }
    if ((int)uVar4 < 1) {
      return (ulonglong)(uVar7 >> (1U - (char)uVar4 & 0x1f) | (uint)fVar1 & 0x80000000);
    }
    return (ulonglong)(uVar4 << 0x17 | uVar7 - 0x800000 | (uint)fVar1 & 0x80000000);
  }
LAB_1400149a1:
  auVar10._0_4_ = fVar1 * 0.0;
  auVar10._4_12_ = auVar9._4_12_;
  return auVar10._0_8_;
}

