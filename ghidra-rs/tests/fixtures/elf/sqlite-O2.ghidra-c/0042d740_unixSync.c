
undefined4 unixSync(long param_1)

{
  int iVar1;
  int *piVar2;
  char *pcVar3;
  undefined4 uVar4;
  char *pcVar5;
  long in_FS_OFFSET;
  int local_24;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = fsync(*(int *)(param_1 + 0x18));
  if (iVar1 == 0) {
    uVar4 = 0;
    if ((*(byte *)(param_1 + 0x1e) & 8) != 0) {
      iVar1 = (*(code *)PTR_openDirectory_004db3a0)(*(undefined8 *)(param_1 + 0x38),&local_24);
      if (iVar1 == 0) {
        fsync(local_24);
        iVar1 = (*(code *)PTR_close_004db220)(local_24);
        if (iVar1 != 0) {
          pcVar5 = *(char **)(param_1 + 0x38);
          piVar2 = __errno_location();
          iVar1 = *piVar2;
          pcVar3 = strerror(iVar1);
          if (pcVar5 == (char *)0x0) {
            pcVar5 = "";
          }
          sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9476,iVar1,"close",pcVar5,pcVar3);
        }
      }
      *(ushort *)(param_1 + 0x1e) = *(ushort *)(param_1 + 0x1e) & 0xfff7;
    }
  }
  else {
    piVar2 = __errno_location();
    pcVar5 = *(char **)(param_1 + 0x38);
    iVar1 = *piVar2;
    *(int *)(param_1 + 0x20) = iVar1;
    pcVar3 = strerror(iVar1);
    if (pcVar5 == (char *)0x0) {
      pcVar5 = "";
    }
    uVar4 = 0x40a;
    sqlite3_log(0x40a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9468,iVar1,"full_fsync",pcVar5,pcVar3);
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

