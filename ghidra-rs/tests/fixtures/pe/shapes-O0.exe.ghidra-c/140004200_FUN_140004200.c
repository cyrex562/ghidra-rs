
void FUN_140004200(undefined8 *param_1,undefined8 param_2)

{
  LOCK();
  *param_1 = param_2;
  UNLOCK();
  return;
}

