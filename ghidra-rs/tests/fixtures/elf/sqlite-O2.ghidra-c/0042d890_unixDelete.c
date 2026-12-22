
uint unixDelete(undefined8 param_1,char *param_2,uint param_3)

{
  int iVar1;
  int *piVar2;
  char *pcVar3;
  char *pcVar4;
  uint uVar5;
  long in_FS_OFFSET;
  int local_24;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar1 = (*(code *)PTR_unlink_004db388)(param_2);
  if (iVar1 == -1) {
    piVar2 = __errno_location();
    uVar5 = 0x170a;
    iVar1 = *piVar2;
    if (iVar1 != 2) {
      pcVar4 = strerror(iVar1);
      pcVar3 = "";
      if (param_2 != (char *)0x0) {
        pcVar3 = param_2;
      }
      sqlite3_log(0xa0a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e92,iVar1,"unlink",pcVar3,pcVar4);
      uVar5 = 0xa0a;
    }
  }
  else {
    uVar5 = param_3 & 1;
    if ((param_3 & 1) != 0) {
      iVar1 = (*(code *)PTR_openDirectory_004db3a0)(param_2,&local_24);
      uVar5 = 0;
      if (iVar1 == 0) {
        iVar1 = fsync(local_24);
        uVar5 = 0;
        if (iVar1 != 0) {
          piVar2 = __errno_location();
          iVar1 = *piVar2;
          pcVar4 = strerror(iVar1);
          pcVar3 = "";
          if (param_2 != (char *)0x0) {
            pcVar3 = param_2;
          }
          sqlite3_log(0x50a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e9c,iVar1,"fsync",pcVar3,pcVar4);
          uVar5 = 0x50a;
        }
        iVar1 = (*(code *)PTR_close_004db220)(local_24);
        if (iVar1 != 0) {
          piVar2 = __errno_location();
          iVar1 = *piVar2;
          pcVar3 = strerror(iVar1);
          sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9e9e,iVar1,"close","",pcVar3);
        }
      }
    }
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
}

