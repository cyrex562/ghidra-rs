
undefined2 FUN_1400d3180(undefined2 *param_1,undefined2 param_2)

{
  undefined2 uVar1;
  
  LOCK();
  uVar1 = *param_1;
  *param_1 = param_2;
  UNLOCK();
  return uVar1;
}

