
void FUN_1400160f0(void)

{
  ushort uVar1;
  ushort uVar2;
  float fVar3;
  undefined1 in_XMM0 [16];
  undefined1 extraout_var [12];
  undefined1 auVar4 [16];
  undefined1 extraout_var_00 [12];
  undefined1 auVar5 [16];
  
  uVar1 = in_XMM0._0_2_;
  uVar2 = uVar1 >> 10 & 0x1f;
  if (uVar2 < 0x19) {
    if (uVar2 < 0xf) {
      fVar3 = (float)FUN_140027330();
      auVar5._0_4_ = fVar3 + INFINITY;
      auVar5._4_12_ = extraout_var_00;
      FUN_140026680(auVar5._0_8_);
      if ((short)uVar1 < 0) {
        FUN_140027330();
      }
    }
    else if ((~(ushort)(-1 << (9 - (in_XMM0[1] >> 2) & 0xf)) & uVar1) != 0) {
      fVar3 = (float)FUN_140027330();
      auVar4._0_4_ = fVar3 + INFINITY;
      auVar4._4_12_ = extraout_var;
      FUN_140026680(auVar4._0_8_);
    }
  }
  return;
}

