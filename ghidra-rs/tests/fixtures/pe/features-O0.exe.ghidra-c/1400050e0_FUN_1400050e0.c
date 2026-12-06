
undefined8 FUN_1400050e0(undefined8 *param_1,undefined8 param_2)

{
  undefined8 uVar1;
  
  LOCK();
  uVar1 = *param_1;
  *param_1 = param_2;
  UNLOCK();
  return uVar1;
}

