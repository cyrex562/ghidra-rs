
void FUN_140007e80(longlong param_1)

{
  if (param_1 != 0) {
    LOCK();
    *(longlong *)(param_1 + -0x98) = *(longlong *)(param_1 + -0x98) + 1;
    UNLOCK();
  }
  return;
}

