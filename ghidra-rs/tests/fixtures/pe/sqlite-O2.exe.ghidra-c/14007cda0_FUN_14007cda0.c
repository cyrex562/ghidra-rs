
undefined8 FUN_14007cda0(longlong *param_1,byte *param_2,byte *param_3,ulonglong param_4)

{
  char cVar1;
  byte bVar2;
  bool bVar3;
  undefined7 extraout_var;
  undefined8 uVar4;
  undefined7 extraout_var_00;
  
  cVar1 = FUN_14007c680(param_1,param_2,param_3,param_4);
  if ((int)CONCAT71(extraout_var,cVar1) == 0) {
    return 1;
  }
  bVar2 = *param_3;
  if (bVar2 == 0x2b) {
    uVar4 = FUN_14007cda0(param_1,param_2,*(byte **)(param_3 + 0x10),param_4 & 0xffffffff);
    if ((int)uVar4 != 0) {
      return 1;
    }
    uVar4 = FUN_14007cda0(param_1,param_2,*(byte **)(param_3 + 0x18),param_4 & 0xffffffff);
    if ((int)uVar4 != 0) {
      return 1;
    }
    bVar2 = *param_3;
  }
  if ((bVar2 == 0x33) &&
     (bVar3 = FUN_14007cf20(param_1,param_2,*(byte **)(param_3 + 0x10),param_4 & 0xffffffff,0),
     (int)CONCAT71(extraout_var_00,bVar3) != 0)) {
    return 1;
  }
  return 0;
}

