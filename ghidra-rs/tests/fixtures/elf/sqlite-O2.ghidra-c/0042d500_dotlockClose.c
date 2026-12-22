
undefined8 dotlockClose(long param_1)

{
  int iVar1;
  int *piVar2;
  undefined8 uVar3;
  
  uVar3 = *(undefined8 *)(param_1 + 0x28);
  if (*(char *)(param_1 + 0x1c) != '\0') {
    iVar1 = (*(code *)PTR_rmdir_004db3d0)(uVar3);
    uVar3 = *(undefined8 *)(param_1 + 0x28);
    if (iVar1 < 0) {
      piVar2 = __errno_location();
      if (*piVar2 != 2) {
        *(int *)(param_1 + 0x20) = *piVar2;
      }
    }
    else {
      *(undefined1 *)(param_1 + 0x1c) = 0;
    }
  }
  sqlite3_free(uVar3);
  closeUnixFile_isra_0(param_1);
  return 0;
}

