
undefined1  [16] FUN_14001086c(undefined1 param_1 [16])

{
  undefined1 auVar1 [16];
  int iVar2;
  float fVar3;
  float fVar4;
  float fVar5;
  undefined4 uVar6;
  undefined8 uVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  
  fVar4 = param_1._0_4_;
  uVar6 = param_1._4_4_;
  uVar7 = param_1._8_8_;
  if ((int)fVar4 < 0x800000) {
    if (fVar4 != 0.0) {
      if ((int)fVar4 < 0) {
        return ZEXT416((uint)((fVar4 - fVar4) / 0.0));
      }
      iVar2 = -0x98;
      fVar4 = fVar4 * 33554432.0;
LAB_1400108d4:
      fVar5 = (float)(((int)fVar4 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
      fVar8 = fVar5 / (fVar5 + 2.0);
      fVar9 = fVar8 * fVar8;
      fVar11 = fVar9 * fVar9;
      fVar10 = fVar5 * fVar5 * 0.5;
      fVar3 = (float)((uint)(fVar5 - fVar10) & 0xfffff000);
      fVar5 = ((fVar5 - fVar3) - fVar10) +
              fVar8 * (fVar10 + fVar9 * (fVar11 * 0.28498787 + 0.6666666) +
                                fVar11 * (fVar11 * 0.24279079 + 0.40000972));
      fVar4 = (float)(int)(iVar2 + ((int)fVar4 + 0x4afb0dU >> 0x17));
      return ZEXT416((uint)(fVar4 * 0.3010292 +
                           fVar3 * 0.43432617 +
                           fVar5 * 0.43432617 +
                           fVar4 * 7.903415e-07 + (fVar5 + fVar3) * -3.168997e-05));
    }
    uVar6 = 0;
    uVar7 = 0;
    fVar3 = -1.0 / (fVar4 * fVar4);
  }
  else {
    fVar3 = fVar4;
    if ((uint)fVar4 >> 0x17 < 0xff) {
      fVar3 = 0.0;
      uVar6 = 0;
      uVar7 = 0;
      if (fVar4 != 1.0) {
        iVar2 = -0x7f;
        goto LAB_1400108d4;
      }
    }
  }
  auVar1._4_4_ = uVar6;
  auVar1._0_4_ = fVar3;
  auVar1._8_8_ = uVar7;
  return auVar1;
}

