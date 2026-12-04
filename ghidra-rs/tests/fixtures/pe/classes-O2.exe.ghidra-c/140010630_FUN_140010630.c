
undefined1 FUN_140010630(undefined1 *param_1,undefined1 param_2)

{
  undefined1 uVar1;
  
  LOCK();
  uVar1 = *param_1;
  *param_1 = param_2;
  UNLOCK();
  return uVar1;
}

