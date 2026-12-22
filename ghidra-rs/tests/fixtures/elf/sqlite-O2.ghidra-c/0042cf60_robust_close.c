
char * robust_close(long param_1,undefined4 param_2,undefined4 param_3)

{
  int __errnum;
  char *pcVar1;
  int *piVar2;
  char *pcVar3;
  
  pcVar1 = (char *)(*(code *)PTR_close_004db220)(param_2);
  if ((int)pcVar1 != 0) {
    piVar2 = __errno_location();
    __errnum = *piVar2;
    if (param_1 == 0) {
      pcVar3 = "";
      pcVar1 = strerror(__errnum);
    }
    else {
      pcVar3 = *(char **)(param_1 + 0x38);
      pcVar1 = strerror(__errnum);
      if (pcVar3 == (char *)0x0) {
        pcVar3 = "";
      }
    }
    sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",param_3,__errnum,"close",pcVar3);
  }
  return pcVar1;
}

