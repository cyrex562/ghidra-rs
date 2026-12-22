
int sqlite3PagerSavepoint_part_0(long param_1,int param_2,int param_3)

{
  uint uVar1;
  undefined4 uVar2;
  undefined8 uVar3;
  undefined1 *puVar4;
  int iVar5;
  uint uVar6;
  undefined8 *puVar7;
  long lVar8;
  ulong extraout_RDX;
  ulong uVar9;
  ulong extraout_RDX_00;
  long *plVar10;
  undefined8 *puVar11;
  long lVar12;
  ulong uVar13;
  long lVar14;
  uint uVar15;
  long in_FS_OFFSET;
  bool bVar16;
  byte bVar17;
  long *local_60;
  uint local_4c;
  long local_48;
  long local_40;
  
  bVar17 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_3 < *(int *)(param_1 + 0x80)) {
    param_3 = (uint)(param_2 != 1) + param_3;
    if (param_3 < *(int *)(param_1 + 0x80)) {
      uVar13 = (ulong)param_3;
      lVar14 = uVar13 * 0x38;
      do {
        lVar12 = *(long *)(*(long *)(param_1 + 0x78) + 0x10 + lVar14);
        if (lVar12 != 0) {
          if (*(int *)(lVar12 + 8) != 0) {
            puVar7 = (undefined8 *)(lVar12 + 0x10);
            do {
              uVar3 = *puVar7;
              puVar7 = puVar7 + 1;
              sqlite3BitvecDestroy(uVar3);
            } while ((undefined8 *)(lVar12 + 0x200) != puVar7);
          }
          sqlite3_free(lVar12);
        }
        uVar15 = (int)uVar13 + 1;
        uVar13 = (ulong)uVar15;
        lVar14 = lVar14 + 0x38;
      } while ((int)uVar15 < *(int *)(param_1 + 0x80));
    }
    *(int *)(param_1 + 0x80) = param_3;
    if (param_2 == 1) {
      lVar14 = (long)param_3 * 0x38 + *(long *)(param_1 + 0x78);
      if (*(int *)(lVar14 + 0x20) != 0) {
        puVar4 = (undefined1 *)**(long **)(param_1 + 0x58);
        if (puVar4 != (undefined1 *)0x0) {
          if (puVar4 == MemJournalMethods) {
            memjrnlTruncate(*(long **)(param_1 + 0x58),
                            (*(long *)(param_1 + 0xc0) + 4) * (ulong)*(uint *)(lVar14 + 0x1c));
          }
          *(undefined4 *)(param_1 + 0x3c) = *(undefined4 *)(lVar14 + 0x1c);
        }
      }
    }
    else {
      lVar14 = *(long *)(param_1 + 0x120);
      if (lVar14 == 0) {
        if (**(long **)(param_1 + 0x50) == 0) goto LAB_00452b63;
        if ((param_3 != 0) &&
           (local_60 = (long *)(((long)param_3 + -1) * 0x38 + *(long *)(param_1 + 0x78)),
           local_60 != (long *)0x0)) goto LAB_00452997;
        lVar14 = *(long *)(param_1 + 0x60);
        local_60 = (long *)0x0;
        *(undefined4 *)(param_1 + 0x20) = *(undefined4 *)(param_1 + 0x24);
        *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
        puVar7 = (undefined8 *)0x0;
LAB_00452a0e:
        *(undefined8 *)(param_1 + 0x60) = 0;
        uVar13 = 0;
      }
      else {
        if ((param_3 == 0) ||
           (local_60 = (long *)(((long)param_3 + -1) * 0x38 + *(long *)(param_1 + 0x78)),
           local_60 == (long *)0x0)) {
          bVar16 = true;
          iVar5 = 0;
          *(undefined4 *)(param_1 + 0x20) = *(undefined4 *)(param_1 + 0x24);
          *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
          if (*(char *)(lVar14 + 0x40) != '\0') {
            plVar10 = *(long **)(lVar14 + 0x30);
            uVar1 = *(uint *)(lVar14 + 0x58);
            puVar7 = (undefined8 *)*plVar10;
            uVar3 = puVar7[1];
            *(undefined8 *)(lVar14 + 0x48) = *puVar7;
            *(undefined8 *)(lVar14 + 0x50) = uVar3;
            uVar3 = puVar7[3];
            *(undefined8 *)(lVar14 + 0x58) = puVar7[2];
            *(undefined8 *)(lVar14 + 0x60) = uVar3;
            uVar3 = puVar7[5];
            uVar6 = *(uint *)(lVar14 + 0x58);
            uVar15 = uVar6 + 1;
            *(undefined8 *)(lVar14 + 0x68) = puVar7[4];
            *(undefined8 *)(lVar14 + 0x70) = uVar3;
            if (uVar15 <= uVar1) {
              while( true ) {
                iVar5 = (int)((ulong)(uVar15 + 0x1000) - 0xfdf >> 0xc);
                if (iVar5 == 0) {
                  uVar2 = *(undefined4 *)(*plVar10 + 0x84 + (ulong)uVar15 * 4);
                }
                else {
                  uVar2 = *(undefined4 *)((ulong)(uVar15 * 4 + 0x84 & 0x3ffc) + plVar10[iVar5]);
                }
                uVar15 = uVar15 + 1;
                iVar5 = pagerUndoCallback(param_1,uVar2);
                bVar16 = iVar5 == 0;
                if ((uVar1 < uVar15) || (!bVar16)) break;
                plVar10 = *(long **)(lVar14 + 0x30);
              }
              uVar6 = *(uint *)(lVar14 + 0x58);
            }
            if (uVar1 != uVar6) {
              walCleanupHash(lVar14);
            }
          }
          lVar14 = sqlite3PcacheDirtyList_isra_0(**(undefined8 **)(param_1 + 0x118));
          if ((lVar14 != 0) && (bVar16)) {
            do {
              lVar12 = *(long *)(lVar14 + 0x20);
              iVar5 = pagerUndoCallback(param_1,*(undefined4 *)(lVar14 + 0x30));
              if (lVar12 == 0) break;
              lVar14 = lVar12;
            } while (iVar5 == 0);
          }
          goto LAB_00452b66;
        }
LAB_00452997:
        iVar5 = 7;
        lVar14 = local_60[3];
        puVar7 = (undefined8 *)sqlite3Malloc(0x200);
        if (puVar7 == (undefined8 *)0x0) goto LAB_00452b66;
        *puVar7 = 0;
        puVar7[0x3f] = 0;
        puVar11 = (undefined8 *)((ulong)(puVar7 + 1) & 0xfffffffffffffff8);
        for (uVar13 = (ulong)(((int)puVar7 -
                              (int)(undefined8 *)((ulong)(puVar7 + 1) & 0xfffffffffffffff8)) +
                              0x200U >> 3); uVar13 != 0; uVar13 = uVar13 - 1) {
          *puVar11 = 0;
          puVar11 = puVar11 + (ulong)bVar17 * -2 + 1;
        }
        *(int *)puVar7 = (int)lVar14;
        lVar14 = *(long *)(param_1 + 0x60);
        *(int *)(param_1 + 0x20) = (int)local_60[3];
        *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
        if (*(long *)(param_1 + 0x120) != 0) goto LAB_00452a0e;
        lVar12 = local_60[1];
        lVar8 = *local_60;
        *(long *)(param_1 + 0x60) = lVar8;
        if (lVar12 == 0) {
          lVar12 = lVar14;
        }
        while (lVar8 < lVar12) {
          iVar5 = pager_playback_one_page(param_1,param_1 + 0x60,puVar7,1,1);
          if (iVar5 != 0) goto LAB_00452a8d;
          lVar8 = *(long *)(param_1 + 0x60);
        }
        uVar13 = *(ulong *)(param_1 + 0x60);
      }
LAB_00452a2c:
      do {
        if (lVar14 <= (long)uVar13) {
LAB_00452cad:
          if (local_60 != (long *)0x0) {
            lVar12 = *(long *)(param_1 + 0x120);
            uVar9 = (ulong)*(uint *)((long)local_60 + 0x1c);
            local_48 = (*(long *)(param_1 + 0xc0) + 4) * uVar9;
            if (lVar12 != 0) goto LAB_00452abc;
            goto LAB_00452b1b;
          }
          if (puVar7 == (undefined8 *)0x0) goto LAB_00452b5f;
          if (*(int *)(puVar7 + 1) != 0) {
            iVar5 = 0;
            goto LAB_00452b30;
          }
          sqlite3_free(puVar7);
          goto LAB_00452b5f;
        }
        local_4c = 0;
        iVar5 = readJournalHdr(param_1,0,lVar14,&local_4c,&local_48);
        uVar9 = extraout_RDX;
        if (local_4c != 0) {
LAB_00452c5a:
          if (iVar5 != 0) break;
          uVar15 = 0;
          while (uVar13 = *(ulong *)(param_1 + 0x60), uVar15 < local_4c) {
            if (lVar14 <= (long)uVar13) goto LAB_00452cad;
            uVar15 = uVar15 + 1;
            iVar5 = pager_playback_one_page(param_1,param_1 + 0x60,puVar7,1,1);
            uVar9 = extraout_RDX_00;
            if (iVar5 != 0) goto LAB_00452a81;
          }
          goto LAB_00452a2c;
        }
        uVar13 = *(ulong *)(param_1 + 0x60);
        uVar9 = (ulong)*(uint *)(param_1 + 0xb8) + *(long *)(param_1 + 0x68);
        if (uVar9 == uVar13) {
          lVar8 = lVar14 - uVar9;
          lVar12 = *(long *)(param_1 + 0xc0) + 8;
          uVar9 = lVar8 % lVar12;
          local_4c = (uint)(lVar8 / lVar12);
          goto LAB_00452c5a;
        }
      } while (iVar5 == 0);
LAB_00452a81:
      if (local_60 == (long *)0x0) {
LAB_00452e35:
        if (puVar7 == (undefined8 *)0x0) goto LAB_00452b66;
        if (*(int *)(puVar7 + 1) == 0) {
          sqlite3_free(puVar7,0,uVar9);
          goto LAB_00452b66;
        }
LAB_00452b30:
        puVar11 = puVar7 + 2;
        do {
          uVar3 = *puVar11;
          puVar11 = puVar11 + 1;
          sqlite3BitvecDestroy(uVar3);
        } while (puVar7 + 0x40 != puVar11);
LAB_00452b52:
        sqlite3_free(puVar7);
      }
      else {
LAB_00452a8d:
        lVar12 = *(long *)(param_1 + 0x120);
        uVar9 = (ulong)*(uint *)((long)local_60 + 0x1c);
        local_48 = (*(long *)(param_1 + 0xc0) + 4) * uVar9;
        if (lVar12 == 0) goto LAB_00452e35;
LAB_00452abc:
        if ((int)local_60[6] == *(int *)(lVar12 + 0x88)) {
          uVar15 = *(uint *)((long)local_60 + 0x24);
        }
        else {
          *(undefined4 *)((long)local_60 + 0x24) = 0;
          *(undefined4 *)(local_60 + 6) = *(undefined4 *)(lVar12 + 0x88);
          uVar15 = 0;
        }
        if (uVar15 < *(uint *)(lVar12 + 0x58)) {
          *(uint *)(lVar12 + 0x58) = uVar15;
          *(int *)(lVar12 + 0x60) = (int)local_60[5];
          *(undefined4 *)(lVar12 + 100) = *(undefined4 *)((long)local_60 + 0x2c);
          walCleanupHash();
          uVar9 = (ulong)*(uint *)((long)local_60 + 0x1c);
        }
LAB_00452b1b:
        do {
          if (*(uint *)(param_1 + 0x3c) <= (uint)uVar9) {
            iVar5 = 0;
            break;
          }
          uVar9 = (ulong)((uint)uVar9 + 1);
          iVar5 = pager_playback_one_page(param_1,&local_48,puVar7,0,1);
        } while (iVar5 == 0);
        if (puVar7 != (undefined8 *)0x0) {
          if (*(int *)(puVar7 + 1) != 0) goto LAB_00452b30;
          goto LAB_00452b52;
        }
      }
      if (iVar5 != 0) goto LAB_00452b66;
LAB_00452b5f:
      *(long *)(param_1 + 0x60) = lVar14;
    }
  }
LAB_00452b63:
  iVar5 = 0;
LAB_00452b66:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar5;
}

