
void FUN_14001cc00(undefined8 param_1,int param_2)

{
  int iVar1;
  float fVar2;
  float fVar3;
  undefined1 extraout_var [12];
  undefined1 auVar4 [16];
  undefined1 extraout_var_00 [12];
  undefined1 auVar5 [16];
  
  if (2 < param_2 + 1U) {
    iVar1 = param_2;
    do {
      iVar1 = iVar1 / 2;
      fVar2 = (float)FUN_1400278c0();
      auVar4._0_4_ = fVar2 * fVar2;
      auVar4._4_12_ = extraout_var;
      FUN_140026c10(auVar4._0_8_);
      fVar2 = (float)FUN_1400278c0();
      fVar3 = (float)FUN_1400278c0();
      auVar5._0_4_ = fVar3 * fVar2;
      auVar5._4_12_ = extraout_var_00;
      FUN_140026c10(auVar5._0_8_);
    } while (2 < iVar1 + 1U);
  }
  if (param_2 < 0) {
    fVar2 = (float)FUN_1400278c0();
    FUN_140026c10((ulonglong)(uint)(1.0 / fVar2));
  }
  return;
}

