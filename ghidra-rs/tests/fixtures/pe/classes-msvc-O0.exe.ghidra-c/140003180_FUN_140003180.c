
undefined8 * FUN_140003180(undefined8 *param_1,int param_2)

{
  undefined1 auVar1 [16];
  size_t sVar2;
  undefined8 uVar3;
  
  auVar1._8_8_ = 0;
  auVar1._0_8_ = (longlong)param_2;
  sVar2 = SUB168(ZEXT816(4) * auVar1,0);
  if (SUB168(ZEXT816(4) * auVar1,8) != 0) {
    sVar2 = 0xffffffffffffffff;
  }
  uVar3 = thunk_FUN_140005160(sVar2);
  *param_1 = uVar3;
  *(int *)(param_1 + 1) = param_2;
  *(undefined4 *)((longlong)param_1 + 0xc) = 0;
  return param_1;
}

