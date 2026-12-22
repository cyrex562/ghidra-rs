
void unixShmPurge(long param_1)

{
  undefined8 *puVar1;
  long *plVar2;
  int iVar3;
  int *piVar4;
  char *pcVar5;
  char *pcVar6;
  long lVar7;
  int iVar8;
  
  plVar2 = *(long **)(*(long *)(param_1 + 0x10) + 0x38);
  if ((plVar2 == (long *)0x0) || ((int)plVar2[6] != 0)) {
    return;
  }
  iVar3 = (*(code *)PTR_unixGetpagesize_004db460)();
  iVar8 = iVar3 >> 0xf;
  if (iVar3 < 0x8000) {
    iVar8 = 1;
  }
  lVar7 = 0;
  iVar3 = 0;
  if ((short)plVar2[4] != 0) {
    do {
      while (puVar1 = (undefined8 *)(plVar2[5] + lVar7), (int)plVar2[3] < 0) {
        sqlite3_free();
        iVar3 = iVar3 + iVar8;
        lVar7 = lVar7 + (long)iVar8 * 8;
        if ((int)(uint)*(ushort *)(plVar2 + 4) <= iVar3) goto LAB_0042d5fa;
      }
      iVar3 = iVar3 + iVar8;
      lVar7 = lVar7 + (long)iVar8 * 8;
      (*(code *)PTR_munmap_004db430)(*puVar1,(long)*(int *)((long)plVar2 + 0x1c));
    } while (iVar3 < (int)(uint)*(ushort *)(plVar2 + 4));
  }
LAB_0042d5fa:
  sqlite3_free(plVar2[5]);
  if (-1 < (int)plVar2[3]) {
    iVar3 = (*(code *)PTR_close_004db220)();
    if (iVar3 != 0) {
      piVar4 = __errno_location();
      pcVar6 = *(char **)(param_1 + 0x38);
      iVar3 = *piVar4;
      pcVar5 = strerror(iVar3);
      if (pcVar6 == (char *)0x0) {
        pcVar6 = "";
      }
      sqlite3_log(0x100a,"os_unix.c:%d: (%d) %s(%s) - %s",0x973d,iVar3,"close",pcVar6,pcVar5);
    }
    *(undefined4 *)(plVar2 + 3) = 0xffffffff;
  }
  *(undefined8 *)(*plVar2 + 0x38) = 0;
  sqlite3_free(plVar2);
  return;
}

