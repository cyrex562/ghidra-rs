
void FUN_140003b50(longlong *param_1,undefined8 *param_2)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  undefined8 uVar4;
  
  FUN_1400042e0(param_1);
  lVar1 = FUN_140004360((longlong)param_2);
  lVar2 = FUN_140003210(param_1);
  lVar1 = lVar1 + lVar2 * -4;
  lVar2 = FUN_1400035c0(*param_1);
  lVar3 = FUN_1400035c0(param_1[1]);
  uVar4 = FUN_1400035c0(lVar1);
  FUN_140004380(param_1 + 2,lVar2,lVar3,uVar4);
  uVar4 = FUN_140003b00((longlong)param_2);
  FUN_140004140((longlong)param_2,lVar1,uVar4);
  param_1[1] = *param_1;
  FUN_1400043e0(param_1,(longlong)param_2);
  uVar4 = FUN_140004360((longlong)param_2);
  FUN_1400040f0(param_2,uVar4);
  FUN_140003210(param_1);
  FUN_140004480(param_1);
  return;
}

