
long dispatch(uint param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  
  iVar1 = 0;
  if (param_1 < 3) {
    iVar1 = (**(code **)(&op_table)[param_1])(param_2,param_3);
  }
  return (long)iVar1;
}

