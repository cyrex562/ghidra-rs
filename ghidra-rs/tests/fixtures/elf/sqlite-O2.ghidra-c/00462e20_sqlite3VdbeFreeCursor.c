
void sqlite3VdbeFreeCursor(undefined8 *param_1,char *param_2)

{
  long *plVar1;
  long lVar2;
  char cVar3;
  long lVar4;
  undefined8 *puVar5;
  long lVar6;
  long *plVar7;
  undefined8 uVar8;
  long lVar9;
  
  if (param_2 == (char *)0x0) {
    return;
  }
  cVar3 = *param_2;
  if (cVar3 == '\x01') {
    lVar4 = *(long *)(param_2 + 0x30);
    if (lVar4 != 0) {
      uVar8 = *param_1;
      sqlite3VdbeSorterReset(uVar8,lVar4);
      sqlite3_free(*(undefined8 *)(lVar4 + 0x40));
      sqlite3DbFreeNN(uVar8,lVar4);
      param_2[0x30] = '\0';
      param_2[0x31] = '\0';
      param_2[0x32] = '\0';
      param_2[0x33] = '\0';
      param_2[0x34] = '\0';
      param_2[0x35] = '\0';
      param_2[0x36] = '\0';
      param_2[0x37] = '\0';
      return;
    }
  }
  else {
    if (cVar3 == '\x02') {
      plVar7 = (long *)**(long **)(param_2 + 0x30);
      plVar1 = plVar7 + 1;
      *(int *)plVar1 = (int)*plVar1 + -1;
                    /* WARNING: Could not recover jumptable at 0x00462f9c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (**(code **)(*plVar7 + 0x38))();
      return;
    }
    if (cVar3 == '\0') {
      lVar4 = *(long *)(param_2 + 0x30);
      puVar5 = *(undefined8 **)(lVar4 + 8);
      if (puVar5 != (undefined8 *)0x0) {
        lVar6 = *(long *)(lVar4 + 0x20);
        *(undefined8 *)(puVar5[1] + 8) = *puVar5;
        lVar9 = *(long *)(lVar6 + 0x10);
        if (lVar4 == *(long *)(lVar6 + 0x10)) {
          *(undefined8 *)(lVar6 + 0x10) = *(undefined8 *)(lVar4 + 0x28);
        }
        else {
          do {
            lVar2 = *(long *)(lVar9 + 0x28);
            if (lVar4 == lVar2) {
              *(undefined8 *)(lVar9 + 0x28) = *(undefined8 *)(lVar4 + 0x28);
              break;
            }
            lVar9 = lVar2;
          } while (lVar2 != 0);
        }
        if (-1 < *(char *)(lVar4 + 0x54)) {
          if (*(char *)(lVar4 + 0x54) != '\0') {
            lVar9 = 0;
            do {
              lVar2 = lVar9 * 8;
              lVar9 = lVar9 + 1;
              sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(lVar4 + 0x90 + lVar2) + 0x70));
            } while ((int)lVar9 < (int)*(char *)(lVar4 + 0x54));
          }
          sqlite3PagerUnrefNotNull(*(undefined8 *)(*(long *)(lVar4 + 0x88) + 0x70));
          *(undefined1 *)(lVar4 + 0x54) = 0xff;
        }
        if ((*(char *)(lVar6 + 0x24) == '\0') && (*(long *)(lVar6 + 0x18) != 0)) {
          lVar9 = *(long *)(*(long *)(lVar6 + 0x18) + 0x70);
          *(undefined8 *)(lVar6 + 0x18) = 0;
          lVar9 = *(long *)(lVar9 + 0x28);
          sqlite3PcacheRelease();
          if (*(int *)(*(long *)(lVar9 + 0x118) + 0x18) == 0) {
            pagerUnlockAndRollback(lVar9);
          }
        }
        sqlite3_free(*(undefined8 *)(lVar4 + 0x10));
        sqlite3_free(*(undefined8 *)(lVar4 + 0x18));
        if (((*(byte *)(lVar6 + 0x20) & 4) != 0) && (*(long *)(lVar6 + 0x10) == 0)) {
          sqlite3BtreeClose_isra_0(puVar5);
        }
        *(undefined8 *)(lVar4 + 8) = 0;
      }
    }
  }
  return;
}

