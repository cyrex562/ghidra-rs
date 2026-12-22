
ulong pager_write(long param_1)

{
  undefined8 *puVar1;
  long lVar2;
  undefined8 uVar3;
  long *plVar4;
  ushort uVar5;
  int iVar6;
  uint uVar7;
  ulong uVar8;
  undefined8 *puVar9;
  undefined8 *puVar10;
  undefined8 uVar11;
  undefined4 uVar12;
  byte bVar13;
  
  bVar13 = 0;
  puVar1 = *(undefined8 **)(param_1 + 0x28);
  if (*(char *)((long)puVar1 + 0x15) == '\x02') {
    if (*(uint *)(puVar1 + 6) != 0) {
      return (ulong)*(uint *)(puVar1 + 6);
    }
    if ((puVar1[0x24] == 0) && (*(char *)((long)puVar1 + 9) != '\x02')) {
      uVar3 = *puVar1;
      uVar12 = *(undefined4 *)(puVar1 + 4);
      puVar9 = (undefined8 *)sqlite3Malloc(0x200);
      if (puVar9 == (undefined8 *)0x0) {
        puVar1[8] = 0;
        return 7;
      }
      *puVar9 = 0;
      puVar9[0x3f] = 0;
      puVar10 = (undefined8 *)((ulong)(puVar9 + 1) & 0xfffffffffffffff8);
      for (uVar8 = (ulong)(((int)puVar9 -
                           (int)(undefined8 *)((ulong)(puVar9 + 1) & 0xfffffffffffffff8)) + 0x200U
                          >> 3); uVar8 != 0; uVar8 = uVar8 - 1) {
        *puVar10 = 0;
        puVar10 = puVar10 + (ulong)bVar13 * -2 + 1;
      }
      *(undefined4 *)puVar9 = uVar12;
      puVar1[8] = puVar9;
      plVar4 = (long *)puVar1[10];
      if (*plVar4 == 0) {
        if (*(char *)((long)puVar1 + 9) == '\x04') {
          *plVar4 = (long)MemJournalMethods;
          plVar4[1] = -0xfffffc08;
          *(undefined1 (*) [16])(plVar4 + 2) = (undefined1  [16])0x0;
          *(undefined1 (*) [16])(plVar4 + 4) = (undefined1  [16])0x0;
          *(undefined1 (*) [16])(plVar4 + 6) = (undefined1  [16])0x0;
          *(undefined1 (*) [16])(plVar4 + 8) = (undefined1  [16])0x0;
        }
        else {
          if (*(char *)(puVar1 + 2) == '\0') {
            uVar12 = 0;
            uVar11 = 0x806;
          }
          else {
            uVar11 = 0x100e;
            uVar12 = DAT_004d917c;
          }
          uVar7 = databaseIsUnmoved(puVar1);
          if ((uVar7 != 0) ||
             (uVar7 = sqlite3JournalOpen(uVar3,puVar1[0x1b],puVar1[10],uVar11,uVar12), uVar7 != 0))
          goto LAB_0045156a;
        }
      }
      *(undefined4 *)((long)puVar1 + 0x34) = 0;
      *(undefined1 *)(puVar1 + 3) = 0;
      *(undefined1 (*) [16])(puVar1 + 0xc) = (undefined1  [16])0x0;
      uVar7 = writeJournalHdr_constprop_0(puVar1);
      if (uVar7 != 0) {
LAB_0045156a:
        sqlite3BitvecDestroy(puVar1[8]);
        puVar1[8] = 0;
        return (ulong)uVar7;
      }
    }
    *(undefined1 *)((long)puVar1 + 0x15) = 3;
  }
  uVar5 = *(ushort *)(param_1 + 0x34);
  if ((uVar5 & 0x11) == 0) {
LAB_00451436:
    lVar2 = puVar1[8];
  }
  else {
    if ((uVar5 & 1) == 0) {
      *(ushort *)(param_1 + 0x34) = uVar5 & 0xffef;
      goto LAB_00451436;
    }
    *(ushort *)(param_1 + 0x34) = uVar5 & 0xffef ^ 3;
    pcacheManageDirtyList(param_1,2);
    lVar2 = puVar1[8];
  }
  if (lVar2 != 0) {
    uVar7 = *(uint *)(param_1 + 0x30);
    iVar6 = sqlite3BitvecTestNotNull(lVar2,uVar7);
    if (iVar6 == 0) {
      if (*(uint *)((long)puVar1 + 0x24) < uVar7) {
        uVar5 = *(ushort *)(param_1 + 0x34);
        if (*(char *)((long)puVar1 + 0x15) != '\x04') {
          uVar5 = *(ushort *)(param_1 + 0x34) | 8;
        }
        goto LAB_00451484;
      }
      uVar8 = pagerAddPageToRollbackJournal(param_1);
      if ((int)uVar8 != 0) {
        return uVar8;
      }
    }
  }
  uVar5 = *(ushort *)(param_1 + 0x34);
LAB_00451484:
  iVar6 = *(int *)(puVar1 + 0x10);
  *(ushort *)(param_1 + 0x34) = uVar5 | 4;
  uVar8 = 0;
  if (0 < iVar6) {
    uVar8 = subjournalPageIfRequired(param_1);
  }
  if (*(uint *)(puVar1 + 4) < *(uint *)(param_1 + 0x30)) {
    *(uint *)(puVar1 + 4) = *(uint *)(param_1 + 0x30);
  }
  return uVar8;
}

