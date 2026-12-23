
undefined8 unixSync(long param_1)

{
  char *pcVar1;
  int iVar2;
  int *piVar3;
  char *pcVar4;
  undefined8 uVar5;
  char *pcVar6;
  int local_14;
  
  iVar2 = fsync(*(int *)(param_1 + 0x18));
  if (iVar2 == 0) {
    if ((*(ushort *)(param_1 + 0x1e) >> 3 & 1) == 0) {
      uVar5 = 0;
    }
    else {
      iVar2 = (*(code *)PTR_openDirectory_011188b0)(*(undefined8 *)(param_1 + 0x38),&local_14);
      if (iVar2 == 0) {
        fsync(local_14);
        iVar2 = (*(code *)PTR_close_01118730)(local_14);
        if (iVar2 != 0) {
          pcVar6 = *(char **)(param_1 + 0x38);
          piVar3 = __errno_location();
          iVar2 = *piVar3;
          pcVar4 = strerror(iVar2);
          pcVar1 = "";
          if (pcVar6 != (char *)0x0) {
            pcVar1 = pcVar6;
          }
          sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9476,iVar2,"close",pcVar1,pcVar4);
        }
      }
      uVar5 = 0;
      *(ushort *)(param_1 + 0x1e) = *(ushort *)(param_1 + 0x1e) & 0xfff7;
    }
  }
  else {
    piVar3 = __errno_location();
    iVar2 = *piVar3;
    pcVar6 = *(char **)(param_1 + 0x38);
    *(int *)(param_1 + 0x20) = iVar2;
    pcVar4 = strerror(iVar2);
    pcVar1 = "";
    if (pcVar6 != (char *)0x0) {
      pcVar1 = pcVar6;
    }
    uVar5 = 0x40a;
    sqlite3_log(0x40a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9468,iVar2,"full_fsync",pcVar1,pcVar4);
  }
  return uVar5;
}

