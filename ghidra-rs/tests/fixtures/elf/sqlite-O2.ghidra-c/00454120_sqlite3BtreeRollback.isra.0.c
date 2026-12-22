
void sqlite3BtreeRollback_isra_0(long *param_1,undefined8 param_2,undefined8 param_3)

{
  char cVar1;
  long *plVar2;
  long lVar3;
  undefined8 uVar4;
  int iVar5;
  uint uVar6;
  undefined8 *puVar7;
  long in_FS_OFFSET;
  long local_38;
  long local_30;
  
  plVar2 = (long *)param_1[1];
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  plVar2[1] = *param_1;
  if ((int)param_2 == 0) {
    if (plVar2[2] != 0) {
      iVar5 = saveCursorsOnList(plVar2[2],param_2,0);
      param_3 = 0;
      if (iVar5 != 0) goto LAB_004541a5;
    }
    cVar1 = (char)param_1[2];
  }
  else {
    iVar5 = 0x204;
LAB_004541a5:
    sqlite3BtreeTripAllCursors(param_1,iVar5,param_3);
    cVar1 = (char)param_1[2];
  }
  if (cVar1 == '\x02') {
    sqlite3PagerRollback(*plVar2);
    iVar5 = btreeGetPage(plVar2,1,&local_38,0);
    if (iVar5 == 0) {
      uVar6 = *(uint *)(*(long *)(local_38 + 0x50) + 0x1c);
      if (uVar6 == 0) {
        uVar6 = *(uint *)(*plVar2 + 0x20);
      }
      else {
        uVar6 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
      }
      lVar3 = *(long *)(local_38 + 0x70);
      *(uint *)(plVar2 + 8) = uVar6;
      lVar3 = *(long *)(lVar3 + 0x28);
      sqlite3PcacheRelease();
      if (*(int *)(*(long *)(lVar3 + 0x118) + 0x18) == 0) {
        pagerUnlockAndRollback(lVar3);
      }
    }
    lVar3 = plVar2[0xc];
    *(undefined1 *)((long)plVar2 + 0x24) = 1;
    if (lVar3 != 0) {
      if (*(int *)(lVar3 + 8) != 0) {
        puVar7 = (undefined8 *)(lVar3 + 0x10);
        do {
          uVar4 = *puVar7;
          puVar7 = puVar7 + 1;
          sqlite3BitvecDestroy(uVar4);
        } while (puVar7 != (undefined8 *)(lVar3 + 0x200));
      }
      sqlite3_free(lVar3);
    }
    plVar2[0xc] = 0;
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  btreeEndTransaction(param_1);
  return;
}

