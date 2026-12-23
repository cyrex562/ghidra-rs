
/* WARNING: Removing unreachable block (ram,0x01045378) */

int sqlite3_db_cacheflush(long param_1)

{
  short *psVar1;
  int iVar2;
  bool bVar3;
  int iVar4;
  long lVar5;
  int iVar6;
  ulong uVar7;
  long lVar8;
  undefined8 *puVar9;
  long lVar10;
  undefined8 *puVar11;
  
  uVar7 = (ulong)*(uint *)(param_1 + 0x28);
  if (0 < (int)*(uint *)(param_1 + 0x28)) {
    puVar9 = (undefined8 *)(*(long *)(param_1 + 0x20) + 8);
    do {
      puVar11 = (undefined8 *)*puVar9;
      if (puVar11 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar11[1] + 8) = *puVar11;
      }
      uVar7 = uVar7 - 1;
      puVar9 = puVar9 + 4;
    } while (uVar7 != 0);
  }
  bVar3 = false;
  lVar8 = 0;
  do {
    lVar10 = lVar8;
    iVar2 = *(int *)(param_1 + 0x28);
    if (iVar2 <= lVar10) {
      iVar6 = 0;
      break;
    }
    lVar8 = *(long *)(*(long *)(param_1 + 0x20) + lVar10 * 0x20 + 8);
    iVar6 = 0;
    if (lVar8 != 0) {
      if (*(char *)(lVar8 + 0x10) == '\x02') {
        lVar8 = **(long **)(lVar8 + 8);
        iVar4 = *(int *)(lVar8 + 0x30);
        if (*(char *)(lVar8 + 0x13) == '\0') {
          lVar5 = sqlite3PcacheDirtyList(*(undefined8 *)(lVar8 + 0x118));
          while (iVar4 == 0) {
            while( true ) {
              if (lVar5 == 0) goto LAB_01045334;
              psVar1 = (short *)(lVar5 + 0x36);
              lVar5 = *(long *)(lVar5 + 0x20);
              if (*psVar1 == 0) break;
              iVar4 = 0;
            }
            iVar4 = pagerStress(lVar8);
          }
        }
LAB_01045334:
        if (iVar4 == 5) {
          bVar3 = true;
        }
        iVar6 = 0;
        if (iVar4 != 5) {
          iVar6 = iVar4;
        }
      }
      else {
        iVar6 = 0;
      }
    }
    lVar8 = lVar10 + 1;
  } while (iVar6 == 0);
  iVar4 = 5;
  if (!bVar3 || lVar10 < iVar2) {
    iVar4 = iVar6;
  }
  return iVar4;
}

