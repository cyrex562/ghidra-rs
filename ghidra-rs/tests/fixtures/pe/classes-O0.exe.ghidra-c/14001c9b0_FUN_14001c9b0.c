
ulonglong FUN_14001c9b0(void)

{
  uint uVar1;
  float fVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined1 in_XMM0 [16];
  undefined1 auVar9 [16];
  
  uVar7 = in_XMM0._0_8_;
  fVar2 = in_XMM0._0_4_;
  if (0x80ffffff < (int)fVar2 + 0x80800000U) {
LAB_14001ca04:
    uVar4 = (int)fVar2 << 8 | 0x80000000;
    if (((uint)fVar2 & 0x800000) != 0) {
      uVar4 = ((uint)fVar2 & 0xffffff) << 7;
    }
    lVar6 = (ulonglong)*(ushort *)(&DAT_14005d638 + ((uint)fVar2 >> 0x10 & 0xfe)) * 0x10000;
    uVar7 = (ulonglong)uVar4 * lVar6 >> 0x20;
    uVar8 = (ulonglong)(0xc0000000 - (int)(uVar7 * lVar6 >> 0x20));
    uVar7 = (ulonglong)((uint)(uVar7 * uVar8 >> 0x1f) & 0xfffffffe);
    uVar3 = (int)((0xc0000000 - (int)(((uint)(lVar6 * uVar8 >> 0x1f) & 0xfffffffe) * uVar7 >> 0x20))
                  * uVar7 >> 0x20) - 1U >> 6;
    uVar5 = uVar3 * uVar3 + uVar4 * -0x10000 + uVar3;
    uVar4 = uVar3 + uVar5 + 1;
    if (uVar4 == 0) {
      uVar1 = 0;
    }
    else {
      uVar1 = 0x1000000;
    }
    return (ulonglong)
           (uint)((float)(uVar3 - ((int)uVar5 >> 0x1f) & 0x7fffff |
                         ((uint)fVar2 >> 1) + 0x1fc00000 & 0x7f800000) +
                 (float)((uVar4 ^ uVar5) & 0x80000000 | uVar1));
  }
  if (fVar2 != INFINITY && fVar2 != 0.0) {
    auVar9._4_12_ = in_XMM0._4_12_;
    if ((uint)fVar2 < 0x7f800001) {
      fVar2 = (float)((int)(fVar2 * 8388608.0) + -0xb800000);
      goto LAB_14001ca04;
    }
    auVar9._0_4_ = (fVar2 - fVar2) / 0.0;
    uVar7 = auVar9._0_8_;
  }
  return uVar7;
}

