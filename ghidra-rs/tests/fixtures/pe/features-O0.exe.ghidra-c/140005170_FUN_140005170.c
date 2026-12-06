
void FUN_140005170(undefined4 *param_1,undefined4 param_2)

{
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return;
}

