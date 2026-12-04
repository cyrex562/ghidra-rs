
undefined8 dispatch(int param_1,undefined4 param_2,undefined4 param_3)

{
  undefined8 uVar1;
  
  if ((param_1 < 0) || (2 < param_1)) {
    uVar1 = 0;
  }
  else {
    uVar1 = (*(code *)(&op_table)[param_1])(param_2,param_3);
  }
  return uVar1;
}

