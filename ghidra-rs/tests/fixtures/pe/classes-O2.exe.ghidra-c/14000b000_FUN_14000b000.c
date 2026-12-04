
ulonglong * FUN_14000b000(ulonglong *param_1,undefined8 *param_2,ulonglong param_3)

{
  undefined8 *puVar1;
  ulonglong uVar2;
  
  uVar2 = *param_1 & 0xfffffffffffffffe;
  if (param_3 < uVar2) {
    puVar1 = (undefined8 *)param_1[2];
    param_1[1] = param_3;
    FUN_14000ff70(puVar1,param_2,param_3 * 2);
    *(undefined2 *)((longlong)puVar1 + param_3 * 2) = 0;
  }
  else {
    FUN_140009630(param_1,uVar2 - 1,(param_3 - uVar2) + 1,param_1[1],0,param_1[1],param_3,param_2);
  }
  return param_1;
}

