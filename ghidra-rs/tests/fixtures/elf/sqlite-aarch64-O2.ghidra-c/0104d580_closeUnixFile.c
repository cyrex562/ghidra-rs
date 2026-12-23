
void closeUnixFile(undefined8 *param_1)

{
  char *pcVar1;
  int iVar2;
  int *piVar3;
  char *pcVar4;
  long lVar5;
  char *pcVar6;
  
  if (param_1[0xd] != 0) {
    (*(code *)PTR_munmap_01118940)(param_1[0xd],param_1[0xb]);
    param_1[0xd] = 0;
    param_1[10] = 0;
    param_1[0xb] = 0;
  }
  if (-1 < *(int *)(param_1 + 3)) {
    iVar2 = (*(code *)PTR_close_01118730)();
    if (iVar2 != 0) {
      pcVar6 = (char *)param_1[7];
      piVar3 = __errno_location();
      iVar2 = *piVar3;
      pcVar4 = strerror(iVar2);
      pcVar1 = "";
      if (pcVar6 != (char *)0x0) {
        pcVar1 = pcVar6;
      }
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x8dea,iVar2,"close",pcVar1,pcVar4);
    }
    *(undefined4 *)(param_1 + 3) = 0xffffffff;
  }
  lVar5 = param_1[6];
  if (lVar5 != 0) {
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(lVar5);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar5);
  }
  param_1[0xe] = 0;
  param_1[3] = 0;
  param_1[2] = 0;
  param_1[5] = 0;
  param_1[4] = 0;
  param_1[7] = 0;
  param_1[6] = 0;
  param_1[9] = 0;
  param_1[8] = 0;
  param_1[0xb] = 0;
  param_1[10] = 0;
  param_1[0xd] = 0;
  param_1[0xc] = 0;
  param_1[1] = 0;
  *param_1 = 0;
  return;
}

