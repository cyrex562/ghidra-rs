
void FUN_140002e50(undefined8 *param_1)

{
  int *piVar1;
  longlong lVar2;
  
  *param_1 = &PTR_FUN_140055738;
  lVar2 = param_1[1];
  LOCK();
  piVar1 = (int *)(lVar2 + -8);
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (*piVar1 < 0) {
    FUN_140004d10((void *)(lVar2 + -0x18));
  }
  FUN_140003030();
  FUN_140004d10(param_1);
  return;
}

