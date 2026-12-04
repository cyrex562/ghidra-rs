
void FUN_140004210(undefined4 *param_1,undefined4 param_2)

{
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return;
}

