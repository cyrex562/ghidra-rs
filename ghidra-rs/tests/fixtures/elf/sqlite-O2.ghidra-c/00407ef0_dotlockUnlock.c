
undefined8 dotlockUnlock(long param_1,uint param_2)

{
  int iVar1;
  int *piVar2;
  
  if (*(byte *)(param_1 + 0x1c) != param_2) {
    if (param_2 != 1) {
      iVar1 = (*(code *)PTR_rmdir_004db3d0)(*(undefined8 *)(param_1 + 0x28));
      if (iVar1 < 0) {
        piVar2 = __errno_location();
        if (*piVar2 != 2) {
          *(int *)(param_1 + 0x20) = *piVar2;
          return 0x80a;
        }
      }
      else {
        *(undefined1 *)(param_1 + 0x1c) = 0;
      }
      return 0;
    }
    *(undefined1 *)(param_1 + 0x1c) = 1;
  }
  return 0;
}

