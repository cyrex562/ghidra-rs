
long FUN_01014f50(long param_1,undefined8 param_2)

{
  int iVar1;
  
  if (param_1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = FUN_01014fac(param_1,param_2,0);
  }
  return (long)iVar1;
}

