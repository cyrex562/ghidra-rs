
longlong FUN_140008da0(longlong param_1,longlong param_2)

{
  int *piVar1;
  longlong lVar2;
  longlong lVar3;
  
  lVar2 = *(longlong *)(param_1 + 8);
  lVar3 = *(longlong *)(param_2 + 8);
  *(longlong *)(param_1 + 8) = lVar3;
  LOCK();
  piVar1 = (int *)(lVar3 + -8);
  *piVar1 = *piVar1 + 1;
  UNLOCK();
  LOCK();
  piVar1 = (int *)(lVar2 + -8);
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (*piVar1 < 0) {
    FUN_140007720((void *)(lVar2 + -0x18));
  }
  return param_1;
}

