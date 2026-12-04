
void FUN_140008f00(undefined8 *param_1,longlong param_2)

{
  int *piVar1;
  longlong lVar2;
  
  *param_1 = &PTR_FUN_1400587c0;
  lVar2 = *(longlong *)(param_2 + 8);
  param_1[1] = lVar2;
  LOCK();
  piVar1 = (int *)(lVar2 + -8);
  *piVar1 = *piVar1 + 1;
  UNLOCK();
  return;
}

