
undefined8 dotlockUnlock(long param_1,uint param_2)

{
  int iVar1;
  undefined8 uVar2;
  int *piVar3;
  
  if (param_2 == *(byte *)(param_1 + 0x1c)) {
    return 0;
  }
  if (param_2 == 1) {
    *(undefined1 *)(param_1 + 0x1c) = 1;
    return 0;
  }
  iVar1 = (*(code *)PTR_rmdir_011188e0)(*(undefined8 *)(param_1 + 0x28));
  if (iVar1 < 0) {
    piVar3 = __errno_location();
    if (*piVar3 == 2) {
      uVar2 = 0;
    }
    else {
      uVar2 = 0x80a;
      *(int *)(param_1 + 0x20) = *piVar3;
    }
  }
  else {
    uVar2 = 0;
    *(undefined1 *)(param_1 + 0x1c) = 0;
  }
  return uVar2;
}

