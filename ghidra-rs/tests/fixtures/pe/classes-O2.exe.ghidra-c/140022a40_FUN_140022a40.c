
ulonglong FUN_140022a40(ulonglong param_1)

{
  ushort uVar1;
  uint uVar2;
  ushort uVar3;
  ushort uVar4;
  float fVar5;
  undefined4 extraout_XMM0_Db;
  ulonglong uVar6;
  undefined4 extraout_XMM0_Db_00;
  
  uVar1 = (ushort)param_1;
  uVar2 = ((uint)param_1 & 0xffff) >> 10;
  uVar3 = (ushort)uVar2 & 0x1f;
  if (uVar3 < 0x19) {
    if (uVar3 < 0xf) {
      fVar5 = (float)FUN_140033770();
      uVar6 = FUN_140032ac0(CONCAT44(extraout_XMM0_Db_00,fVar5 + INFINITY));
      if ((short)uVar1 < 0) {
        param_1 = uVar6 & 0xffffffffffff0000 | 0x8000;
      }
      else {
        uVar3 = 0x3c00;
        if (uVar1 == 0) {
          uVar3 = 0;
        }
        param_1 = uVar6 & 0xffffffffffff0000 | (ulonglong)uVar3;
      }
    }
    else {
      uVar3 = (ushort)(-1 << (9U - (char)uVar2 & 0xf));
      uVar4 = ~uVar3;
      if ((uVar4 & uVar1) != 0) {
        fVar5 = (float)FUN_140033770();
        uVar6 = FUN_140032ac0(CONCAT44(extraout_XMM0_Db,fVar5 + INFINITY));
        if ((short)uVar1 < 0) {
          uVar4 = 0;
        }
        param_1 = uVar6 & 0xffffffffffff0000 | (ulonglong)(uVar3 & uVar4 + uVar1);
      }
    }
  }
  return param_1;
}

