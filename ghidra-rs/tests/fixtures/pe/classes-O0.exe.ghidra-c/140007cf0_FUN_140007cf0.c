
void FUN_140007cf0(longlong param_1)

{
  longlong *plVar1;
  
  if (param_1 != 0) {
    LOCK();
    plVar1 = (longlong *)(param_1 + -0x98);
    *plVar1 = *plVar1 + -1;
    UNLOCK();
    if (*plVar1 == 0) {
      if (*(code **)(param_1 + -0x88) != (code *)0x0) {
        (**(code **)(param_1 + -0x88))();
      }
      FUN_140038fe0((undefined8 *)(param_1 + -0xa0));
    }
  }
  return;
}

