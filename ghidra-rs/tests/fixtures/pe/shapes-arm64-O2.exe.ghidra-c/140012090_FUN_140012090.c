
undefined1  [16] FUN_140012090(undefined1 param_1 [16])

{
  undefined1 auVar1 [16];
  int iVar2;
  float fVar3;
  float fVar4;
  undefined4 uVar5;
  undefined8 uVar6;
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  
  fVar3 = param_1._0_4_;
  uVar5 = param_1._4_4_;
  uVar6 = param_1._8_8_;
  if ((int)fVar3 < 0x800000) {
    if (fVar3 != 0.0) {
      if ((int)fVar3 < 0) {
        return ZEXT416((uint)((fVar3 - fVar3) / 0.0));
      }
      iVar2 = -0x98;
      fVar3 = fVar3 * 33554432.0;
LAB_1400120f8:
      fVar4 = (float)(((int)fVar3 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
      fVar7 = fVar4 / (fVar4 + 2.0);
      fVar8 = fVar7 * fVar7;
      fVar9 = fVar8 * fVar8;
      fVar10 = (float)(int)(iVar2 + ((int)fVar3 + 0x4afb0dU >> 0x17));
      fVar3 = fVar4 * fVar4 * 0.5;
      return ZEXT416((uint)(fVar10 * 0.6931381 +
                           fVar4 + ((fVar10 * 9.058001e-06 +
                                    fVar7 * (fVar3 + fVar8 * (fVar9 * 0.28498787 + 0.6666666) +
                                                     fVar9 * (fVar9 * 0.24279079 + 0.40000972))) -
                                   fVar3)));
    }
    uVar5 = 0;
    uVar6 = 0;
    fVar4 = -1.0 / (fVar3 * fVar3);
  }
  else {
    fVar4 = fVar3;
    if ((uint)fVar3 >> 0x17 < 0xff) {
      fVar4 = 0.0;
      uVar5 = 0;
      uVar6 = 0;
      if (fVar3 != 1.0) {
        iVar2 = -0x7f;
        goto LAB_1400120f8;
      }
    }
  }
  auVar1._4_4_ = uVar5;
  auVar1._0_4_ = fVar4;
  auVar1._8_8_ = uVar6;
  return auVar1;
}

