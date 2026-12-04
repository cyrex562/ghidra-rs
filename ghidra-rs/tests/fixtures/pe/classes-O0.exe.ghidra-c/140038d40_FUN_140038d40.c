
undefined8 FUN_140038d40(undefined8 param_1)

{
  undefined8 uVar1;
  
  uVar1 = DAT_140072470;
  LOCK();
  DAT_140072470 = param_1;
  UNLOCK();
  return uVar1;
}

