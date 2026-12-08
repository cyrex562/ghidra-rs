
longlong FUN_140005820(int param_1)

{
  char cVar1;
  uint7 extraout_var;
  undefined7 extraout_var_00;
  uint7 extraout_var_01;
  uint7 uVar2;
  
  if (param_1 == 0) {
    DAT_140009260 = 1;
  }
  FUN_140005d40();
  cVar1 = FUN_140005b30();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_140005b30();
    if (cVar1 != '\0') {
      return CONCAT71(extraout_var_00,1);
    }
    FUN_140005b30();
    uVar2 = extraout_var_01;
  }
  return (ulonglong)uVar2 << 8;
}

