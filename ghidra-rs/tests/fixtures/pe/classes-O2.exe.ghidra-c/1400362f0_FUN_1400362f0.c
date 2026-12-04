
undefined8 FUN_1400362f0(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = DAT_14006f470;
  LOCK();
  DAT_14006f470 = param_1;
  UNLOCK();
  return uVar1;
}

