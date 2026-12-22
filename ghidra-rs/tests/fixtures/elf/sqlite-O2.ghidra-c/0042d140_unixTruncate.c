
undefined8 unixTruncate(long param_1,long param_2)

{
  undefined4 uVar1;
  int __errnum;
  undefined8 uVar2;
  int *piVar3;
  char *pcVar4;
  long lVar5;
  char *pcVar6;
  
  lVar5 = (long)*(int *)(param_1 + 0x48);
  if (0 < *(int *)(param_1 + 0x48)) {
    param_2 = lVar5 * ((lVar5 + -1 + param_2) / lVar5);
  }
  uVar1 = *(undefined4 *)(param_1 + 0x18);
  do {
    uVar2 = (*(code *)PTR_ftruncate64_004db298)(uVar1,param_2);
    if (-1 < (int)uVar2) {
      if ((int)uVar2 == 0) {
        if (param_2 < *(long *)(param_1 + 0x50)) {
          *(long *)(param_1 + 0x50) = param_2;
        }
        return uVar2;
      }
      break;
    }
    piVar3 = __errno_location();
  } while (*piVar3 == 4);
  piVar3 = __errno_location();
  pcVar6 = *(char **)(param_1 + 0x38);
  __errnum = *piVar3;
  *(int *)(param_1 + 0x20) = __errnum;
  pcVar4 = strerror(__errnum);
  if (pcVar6 == (char *)0x0) {
    pcVar6 = "";
  }
  sqlite3_log(0x60a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9495,__errnum,"ftruncate",pcVar6,pcVar4);
  return 0x60a;
}

