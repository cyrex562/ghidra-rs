
ulonglong FUN_1400021f0(byte *param_1)

{
  byte bVar1;
  ulonglong uVar2;
  undefined7 extraout_var;
  ulonglong local_20;
  
  uVar2 = FUN_1400026f0(param_1);
  if ((uVar2 & 1) == 0) {
    bVar1 = FUN_1400048f0(param_1);
    local_20 = CONCAT71(extraout_var,bVar1);
  }
  else {
    local_20 = FUN_1400048d0((longlong)param_1);
  }
  return local_20;
}

