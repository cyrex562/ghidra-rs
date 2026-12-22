
undefined4 dispatch(ulong param_1,undefined4 param_2,undefined4 param_3)

{
  undefined4 uVar1;
  
  uVar1 = 0;
  if (param_1 < 3) {
    uVar1 = (*(code *)(&op_table)[(int)param_1])(param_2,param_3);
  }
  return uVar1;
}

