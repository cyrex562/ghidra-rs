
undefined8 FUN_140010600(undefined8 *param_1,undefined8 param_2)

{
  undefined8 uVar1;
  
  LOCK();
  uVar1 = *param_1;
  *param_1 = param_2;
  UNLOCK();
  return uVar1;
}

