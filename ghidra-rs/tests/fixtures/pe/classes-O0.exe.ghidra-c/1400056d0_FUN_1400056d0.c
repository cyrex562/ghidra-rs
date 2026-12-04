
void FUN_1400056d0(undefined8 *param_1)

{
  int *piVar1;
  longlong lVar2;
  
  *param_1 = &PTR_FUN_140058798;
  lVar2 = param_1[1];
  LOCK();
  piVar1 = (int *)(lVar2 + -8);
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (*piVar1 < 0) {
    FUN_140007720((void *)(lVar2 + -0x18));
  }
  FUN_140005a40();
  return;
}

