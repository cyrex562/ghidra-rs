
undefined8 unixTruncate(long param_1,long param_2)

{
  char *pcVar1;
  undefined4 uVar2;
  long lVar3;
  int iVar4;
  int *piVar5;
  char *pcVar6;
  ulong uVar7;
  char *pcVar8;
  
  uVar7 = (ulong)*(uint *)(param_1 + 0x48);
  if (0 < (int)*(uint *)(param_1 + 0x48)) {
    lVar3 = 0;
    if (uVar7 != 0) {
      lVar3 = (long)(param_2 + uVar7 + -1) / (long)uVar7;
    }
    param_2 = lVar3 * uVar7;
  }
  uVar2 = *(undefined4 *)(param_1 + 0x18);
  do {
    iVar4 = (*(code *)PTR_ftruncate64_011187a8)(uVar2,param_2);
    if (-1 < iVar4) {
      if (iVar4 == 0) {
        if (param_2 < *(long *)(param_1 + 0x50)) {
          *(long *)(param_1 + 0x50) = param_2;
          return 0;
        }
        return 0;
      }
      piVar5 = __errno_location();
      break;
    }
    piVar5 = __errno_location();
  } while (*piVar5 == 4);
  iVar4 = *piVar5;
  pcVar8 = *(char **)(param_1 + 0x38);
  *(int *)(param_1 + 0x20) = iVar4;
  pcVar6 = strerror(iVar4);
  pcVar1 = "";
  if (pcVar8 != (char *)0x0) {
    pcVar1 = pcVar8;
  }
  sqlite3_log(0x60a,"os_unix.c:%d: (%d) %s(%s) - %s",0x9495,iVar4,"ftruncate",pcVar1,pcVar6);
  return 0x60a;
}

