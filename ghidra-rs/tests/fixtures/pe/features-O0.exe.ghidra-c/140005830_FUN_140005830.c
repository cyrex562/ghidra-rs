
longlong FUN_140005830(longlong *param_1,longlong param_2)

{
  longlong lVar1;
  
  LOCK();
  lVar1 = *param_1;
  *param_1 = *param_1 - param_2;
  UNLOCK();
  return lVar1;
}

