
longlong FUN_1400029b0(int param_1)

{
  char cVar1;
  uint7 extraout_var;
  undefined7 extraout_var_00;
  uint7 extraout_var_01;
  uint7 uVar2;
  
  if (param_1 == 0) {
    DAT_140006238 = 1;
  }
  FUN_140002ee0();
  cVar1 = FUN_140002cd0();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_140002cd0();
    if (cVar1 != '\0') {
      return CONCAT71(extraout_var_00,1);
    }
    FUN_140002cd0();
    uVar2 = extraout_var_01;
  }
  return (ulonglong)uVar2 << 8;
}

