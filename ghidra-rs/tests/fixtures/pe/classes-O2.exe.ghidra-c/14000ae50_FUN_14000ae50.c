
void FUN_14000ae50(ulonglong *param_1,ulonglong *param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  
  if ((*param_2 & 1) == 0) {
    param_1[2] = param_2[2];
    uVar1 = param_2[1];
    *param_1 = *param_2;
    param_1[1] = uVar1;
    return;
  }
  FUN_14000ad90(param_1,(undefined8 *)param_2[2],param_2[1],param_4);
  return;
}

