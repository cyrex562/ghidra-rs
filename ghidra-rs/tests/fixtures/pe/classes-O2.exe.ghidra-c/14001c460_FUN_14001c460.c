
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_14001c460(void)

{
  undefined1 auVar1 [16];
  uint uVar2;
  float fVar3;
  undefined4 extraout_XMM0_Db;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dd;
  float fVar4;
  ulonglong uVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  float fVar9;
  
  fVar3 = (float)FUN_140033770();
  uVar2 = (uint)fVar3 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    auVar1._4_4_ = extraout_XMM0_Db;
    auVar1._0_4_ = fVar3;
    auVar1._8_4_ = extraout_XMM0_Dc;
    auVar1._12_4_ = extraout_XMM0_Dd;
    fVar4 = SUB164(_DAT_140058440 & auVar1,0);
    auVar6._4_12_ = SUB1612(_DAT_140058440 & auVar1,4);
    if (0x7d < uVar2) {
      fVar9 = (fVar4 + 8388608.0 + -8388608.0) - fVar4;
      if (fVar9 <= 0.5) {
        auVar7._0_4_ = fVar4 + fVar9;
        auVar7._4_12_ = auVar6._4_12_;
        uVar5 = auVar7._0_8_;
        if (fVar9 <= -0.5) {
          auVar8._0_4_ = auVar7._0_4_ + 1.0;
          auVar8._4_12_ = auVar6._4_12_;
          uVar5 = auVar8._0_8_;
        }
      }
      else {
        auVar6._0_4_ = fVar4 + fVar9 + -1.0;
        uVar5 = auVar6._0_8_;
      }
      if ((int)fVar3 < 0) {
        uVar5 = uVar5 ^ 0x8000000080000000;
      }
      uVar5 = FUN_140032ac0(uVar5);
      return uVar5;
    }
    fVar3 = fVar3 * 0.0;
  }
  uVar5 = FUN_140032ac0(CONCAT44(extraout_XMM0_Db,fVar3));
  return uVar5;
}

