
int unixRandomness(undefined8 param_1,int param_2,time_t *param_3)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  char *pcVar4;
  long in_FS_OFFSET;
  time_t local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  memset(param_3,0,(long)param_2);
  randomnessPid = getpid();
  iVar1 = robust_open("/dev/urandom",0,0);
  if (iVar1 < 0) {
    time(&local_38);
    *param_3 = local_38;
    *(__pid_t *)(param_3 + 1) = randomnessPid;
    param_2 = 0xc;
  }
  else {
    do {
      iVar2 = (*(code *)PTR_read_004db2c8)(iVar1,param_3,(long)param_2);
      if (-1 < iVar2) break;
      piVar3 = __errno_location();
    } while (*piVar3 == 4);
    iVar1 = (*(code *)PTR_close_004db220)(iVar1);
    if (iVar1 != 0) {
      piVar3 = __errno_location();
      iVar1 = *piVar3;
      pcVar4 = strerror(iVar1);
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9fdc,iVar1,"close","",pcVar4);
    }
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_2;
}

