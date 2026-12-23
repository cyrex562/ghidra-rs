
undefined1  [16] FUN_14000bca0(undefined1 param_1 [16])

{
  uint uVar1;
  uint uVar2;
  undefined1 auVar3 [16];
  uint uVar4;
  uint uVar5;
  float2 fVar6;
  undefined2 uVar7;
  undefined4 uVar8;
  undefined8 uVar9;
  
  fVar6 = param_1._0_2_;
  uVar7 = param_1._2_2_;
  uVar8 = param_1._4_4_;
  uVar9 = param_1._8_8_;
  uVar5 = param_1._0_4_;
  uVar4 = uVar5 >> 10 & 0x3f;
  if (uVar4 - 0x1f < 0xffffffe2) {
    if (((float)fVar6 == 0.0) || ((uVar5 & 0xffff) == 0x7c00)) goto LAB_14000bd60;
    if (0x7c00 < (uVar5 & 0xffff)) {
      return ZEXT216(0x7e00);
    }
    fVar6 = (float2)((float)fVar6 * 1024.0);
    uVar5 = (uint)(ushort)fVar6;
    uVar4 = ((ushort)fVar6 >> 10) - 10;
  }
  uVar1 = uVar5 << 5 | 0xffff8000;
  if ((uVar4 & 1) != 0) {
    uVar1 = (uVar5 & 0x7ff) << 4;
  }
  uVar2 = (uVar1 & 0xfff0) * (uint)*(ushort *)(&DAT_140026808 + (ulonglong)(uVar5 >> 4 & 0x7f) * 2)
          >> 0x10;
  uVar2 = ((0xc000 - (uVar2 * *(ushort *)(&DAT_140026808 + (ulonglong)(uVar5 >> 4 & 0x7f) * 2) >>
                     0x10) & 0xffff) * uVar2 >> 0x10) - 1 >> 3 & 0x1fff;
  uVar1 = uVar2 * uVar2 + uVar1 * -0x40 + uVar2;
  uVar5 = uVar2 + uVar1 + 1;
  uVar4 = uVar4 * 0x200 + 0x1e00 & 0xfffffc00;
  fVar6 = (float2)((ushort)uVar4 | (short)uVar2 + (short)((uVar1 & 0x8000) >> 0xf) & 0x3ffU);
  uVar7 = (undefined2)(uVar4 >> 0x10);
  uVar8 = 0;
  uVar9 = 0;
  if ((uVar5 & 0xffff) != 0) {
    fVar6 = (float2)((float)fVar6 + (float)(float2)(((ushort)uVar5 ^ (ushort)uVar1) & 0x8000 | 1));
    uVar7 = 0;
    uVar8 = 0;
    uVar9 = 0;
  }
LAB_14000bd60:
  auVar3._2_2_ = uVar7;
  auVar3._0_2_ = fVar6;
  auVar3._4_4_ = uVar8;
  auVar3._8_8_ = uVar9;
  return auVar3;
}

