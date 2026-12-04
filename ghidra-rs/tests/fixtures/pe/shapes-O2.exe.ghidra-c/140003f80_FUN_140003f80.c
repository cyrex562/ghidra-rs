
void FUN_140003f80(undefined8 *param_1,undefined8 param_2)

{
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return;
}

