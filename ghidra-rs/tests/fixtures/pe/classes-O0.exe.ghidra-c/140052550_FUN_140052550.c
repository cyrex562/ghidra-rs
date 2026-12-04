
void FUN_140052550(longlong param_1)

{
  int iVar1;
  int *piVar2;
  
  piVar2 = (int *)(param_1 + 0x18);
  iVar1 = *(int *)(param_1 + 0x14);
  do {
    if (*piVar2 != 0) {
      *piVar2 = *piVar2 + -1;
      return;
    }
    *piVar2 = -1;
    piVar2 = piVar2 + 1;
  } while (piVar2 < (int *)(param_1 + (longlong)iVar1 * 4 + 0x18));
  return;
}

