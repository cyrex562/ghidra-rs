
undefined1  [16] FUN_14000ba54(undefined1 param_1 [16])

{
  uint uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  uint uVar4;
  longlong lVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  float fVar9;
  undefined4 uVar10;
  undefined8 uVar11;
  
  fVar9 = param_1._0_4_;
  uVar10 = param_1._4_4_;
  uVar11 = param_1._8_8_;
  if (0x80ffffff < (int)fVar9 + 0x80800000U) {
LAB_14000bab4:
    lVar5 = (ulonglong)*(ushort *)(&DAT_140026788 + (ulonglong)((uint)fVar9 >> 0x11 & 0x7f) * 2) *
            0x10000;
    uVar1 = (int)fVar9 << 8 | 0x80000000;
    if (((uint)fVar9 & 0x800000) != 0) {
      uVar1 = ((uint)fVar9 & 0xffffff) << 7;
    }
    uVar6 = lVar5 * (ulonglong)uVar1 >> 0x20;
    uVar8 = 0xc0000000 - (uVar6 * lVar5 >> 0x20);
    uVar6 = uVar6 * (uVar8 & 0xffffffff) >> 0x1f & 0xfffffffe;
    uVar4 = (uint)((uVar6 * (0xc0000000 -
                             (uVar6 * (lVar5 * (uVar8 & 0xffffffff) >> 0x1f & 0xfffffffe) >> 0x20) &
                            0xffffffff) >> 0x20) + 0xffffffff >> 6) & 0x3ffffff;
    uVar2 = uVar4 * uVar4 + uVar1 * -0x10000 + uVar4;
    uVar1 = uVar4 + uVar2 + 1;
    uVar7 = 0;
    if (uVar1 != 0) {
      uVar7 = 0x1000000;
    }
    return ZEXT416((uint)((float)(((uint)fVar9 >> 1) + 0x1fc00000 & 0x7f800000 |
                                 uVar4 - ((int)uVar2 >> 0x1f) & 0x7fffff) +
                         (float)(uVar7 | (uVar1 ^ uVar2) & 0x80000000)));
  }
  if ((fVar9 != 0.0) && (fVar9 != INFINITY)) {
    if ((uint)fVar9 < 0x7f800001) {
      fVar9 = (float)((int)(fVar9 * 8388608.0) + 0xf4800000);
      goto LAB_14000bab4;
    }
    fVar9 = (fVar9 - fVar9) / 0.0;
    uVar10 = 0;
    uVar11 = 0;
  }
  auVar3._4_4_ = uVar10;
  auVar3._0_4_ = fVar9;
  auVar3._8_8_ = uVar11;
  return auVar3;
}

