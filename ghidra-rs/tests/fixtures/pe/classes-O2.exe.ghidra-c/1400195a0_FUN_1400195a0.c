
void FUN_1400195a0(void)

{
  short sVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  ushort in_XMM0_Wa;
  float fVar6;
  float fVar7;
  ulonglong uVar8;
  undefined1 extraout_var [12];
  undefined1 auVar9 [16];
  undefined1 extraout_var_00 [12];
  undefined1 auVar10 [16];
  
  uVar3 = (uint)in_XMM0_Wa;
  uVar2 = in_XMM0_Wa >> 10;
  if ((ushort)(uVar2 - 0x1f) < 0xffe2) {
    fVar6 = (float)FUN_140033770();
    if (in_XMM0_Wa == 0x7c00 || fVar6 == 0.0) {
      return;
    }
    if (0x7c00 < in_XMM0_Wa) {
      return;
    }
    fVar6 = (float)FUN_140033770();
    auVar10._0_4_ = fVar6 * 1024.0;
    auVar10._4_12_ = extraout_var_00;
    uVar8 = FUN_140032ac0(auVar10._0_8_);
    uVar3 = (uint)uVar8 & 0xffff;
    uVar2 = (short)(uVar3 >> 10) - 10;
  }
  uVar4 = uVar3 << 5 | 0xffff8000;
  if ((uVar2 & 1) != 0) {
    uVar4 = (uVar3 & 0x7ff) << 4;
  }
  uVar5 = (uVar4 & 0xffff) * (uint)*(ushort *)(&DAT_14005a5d8 + (ulonglong)(uVar3 >> 4 & 0x7f) * 2)
          >> 0x10;
  sVar1 = (short)((((0xc000 - (*(ushort *)(&DAT_14005a5d8 + (ulonglong)(uVar3 >> 4 & 0x7f) * 2) *
                               uVar5 >> 0x10) & 0xffff) * uVar5 >> 0x10) - 1 & 0xffff) >> 3);
  if ((short)(sVar1 * sVar1 + (short)uVar4 * -0x40 + sVar1 * 2) != -1) {
    fVar6 = (float)FUN_140033770();
    fVar7 = (float)FUN_140033770();
    auVar9._0_4_ = fVar7 + fVar6;
    auVar9._4_12_ = extraout_var;
    FUN_140032ac0(auVar9._0_8_);
  }
  return;
}

