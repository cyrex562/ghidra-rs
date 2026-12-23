
void unixShmPurge(long param_1)

{
  char *pcVar1;
  uint uVar2;
  int iVar3;
  int *piVar4;
  char *pcVar5;
  long *plVar6;
  long lVar7;
  char *pcVar8;
  ulong uVar9;
  
  plVar6 = *(long **)(*(long *)(param_1 + 0x10) + 0x38);
  if ((plVar6 == (long *)0x0) || ((int)plVar6[6] != 0)) {
    return;
  }
  uVar2 = (*(code *)PTR_unixGetpagesize_01118970)();
  if ((short)plVar6[4] != 0) {
    uVar9 = 0;
    if ((int)uVar2 < 0x8001) {
      uVar2 = 0x8000;
    }
    do {
      if ((int)plVar6[3] < 0) {
        lVar7 = *(long *)(plVar6[5] + uVar9 * 8);
        if (lVar7 != 0) {
          if (sqlite3Config != 0) {
            iVar3 = (*DAT_01118580)(lVar7);
            sqlite3Stat = sqlite3Stat - iVar3;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(lVar7);
        }
      }
      else {
        (*(code *)PTR_munmap_01118940)
                  (*(undefined8 *)(plVar6[5] + uVar9 * 8),(long)*(int *)((long)plVar6 + 0x1c));
      }
      uVar9 = uVar9 + (uVar2 >> 0xf);
    } while (uVar9 < *(ushort *)(plVar6 + 4));
  }
  lVar7 = plVar6[5];
  if (lVar7 != 0) {
    if (sqlite3Config != 0) {
      iVar3 = (*DAT_01118580)(lVar7);
      sqlite3Stat = sqlite3Stat - iVar3;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar7);
  }
  if (-1 < (int)plVar6[3]) {
    iVar3 = (*(code *)PTR_close_01118730)();
    if (iVar3 != 0) {
      pcVar8 = (char *)0x0;
      if (param_1 != 0) {
        pcVar8 = *(char **)(param_1 + 0x38);
      }
      piVar4 = __errno_location();
      iVar3 = *piVar4;
      pcVar5 = strerror(iVar3);
      pcVar1 = "";
      if (pcVar8 != (char *)0x0) {
        pcVar1 = pcVar8;
      }
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x973d,iVar3,"close",pcVar1,pcVar5);
    }
    *(undefined4 *)(plVar6 + 3) = 0xffffffff;
  }
  iVar3 = sqlite3Config;
  *(undefined8 *)(*plVar6 + 0x38) = 0;
  if (iVar3 != 0) {
    iVar3 = (*DAT_01118580)(plVar6);
    sqlite3Stat = sqlite3Stat - iVar3;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0104e19c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(plVar6);
  return;
}

