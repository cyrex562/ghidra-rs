
undefined8 dotlockClose(long param_1)

{
  int iVar1;
  long lVar2;
  int *piVar3;
  
  lVar2 = *(long *)(param_1 + 0x28);
  if (*(char *)(param_1 + 0x1c) != '\0') {
    iVar1 = (*(code *)PTR_rmdir_011188e0)();
    if (iVar1 < 0) {
      piVar3 = __errno_location();
      if (*piVar3 != 2) {
        *(int *)(param_1 + 0x20) = *piVar3;
      }
    }
    else {
      *(undefined1 *)(param_1 + 0x1c) = 0;
    }
    lVar2 = *(long *)(param_1 + 0x28);
  }
  if (lVar2 != 0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)();
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar2);
  }
  closeUnixFile(param_1);
  return 0;
}

