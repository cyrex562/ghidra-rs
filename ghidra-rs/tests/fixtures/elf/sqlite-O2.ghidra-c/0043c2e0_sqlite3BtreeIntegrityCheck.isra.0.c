
undefined1 *
sqlite3BtreeIntegrityCheck_isra_0
          (undefined8 param_1,undefined8 param_2,undefined8 *param_3,uint *param_4,uint param_5,
          uint param_6,int *param_7)

{
  undefined8 uVar1;
  int iVar2;
  void *__s;
  byte *pbVar3;
  uint *puVar4;
  undefined1 *puVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  ulong __n;
  long lVar9;
  long in_FS_OFFSET;
  bool bVar10;
  bool bVar11;
  undefined1 local_120 [8];
  undefined8 *local_118;
  undefined8 local_110;
  void *local_108;
  uint local_100;
  undefined8 local_fc;
  int local_f4;
  char *local_f0;
  undefined8 local_e8;
  undefined8 local_e0;
  undefined1 *puStack_d8;
  undefined4 local_d0;
  int iStack_cc;
  uint local_c8;
  undefined2 local_c4;
  long local_c0;
  undefined8 uStack_b8;
  undefined1 local_a8 [104];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  puStack_d8 = local_a8;
  uVar1 = *(undefined8 *)(param_3[1] + 0x30);
  bVar10 = *param_4 != 0;
  if (bVar10) {
    bVar11 = true;
  }
  else {
    bVar11 = param_4[1] == 1;
  }
  local_110 = *param_3;
  param_3[1] = param_2;
  local_100 = *(uint *)(param_3 + 8);
  local_f4 = 0;
  local_f0 = (char *)0x0;
  local_e8 = 0;
  local_108 = (void *)0x0;
  local_d0 = 100;
  iStack_cc = 1000000000;
  local_c8 = 0;
  local_c4 = 0x100;
  local_fc = (ulong)param_6;
  local_c0 = 0;
  local_e0 = 0;
  local_118 = param_3;
  uStack_b8 = param_1;
  if (local_100 == 0) {
    lVar9 = 0;
  }
  else {
    __n = (ulong)((local_100 >> 3) + 1);
    __s = (void *)sqlite3Malloc(__n);
    if (__s == (void *)0x0) {
      local_f4 = 1;
      local_108 = (void *)0x0;
      lVar9 = local_c0;
    }
    else {
      local_108 = memset(__s,0,__n);
      local_c0 = pcache1Alloc(*(undefined4 *)((long)param_3 + 0x34));
      if (local_c0 == 0) {
        local_f4 = 1;
        lVar9 = 0;
      }
      else {
        uVar6 = sqlite3PendingByte / *(uint *)((long)param_3 + 0x34) + 1;
        if (uVar6 <= local_100) {
          pbVar3 = (byte *)((ulong)(uVar6 >> 3) + (long)local_108);
          *pbVar3 = *pbVar3 | (byte)(1 << ((byte)uVar6 & 7));
        }
        if (bVar11) {
          local_f0 = "Main freelist: ";
          uVar6 = *(uint *)(*(long *)(param_3[3] + 0x50) + 0x24);
          uVar8 = *(uint *)(*(long *)(param_3[3] + 0x50) + 0x20);
          checkList(&local_118,1,
                    uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18,
                    uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18)
          ;
          local_f0 = (char *)0x0;
        }
        if (bVar10) {
          if (*(char *)((long)param_3 + 0x21) == '\0') {
            if (*(int *)(*(long *)(param_3[3] + 0x50) + 0x40) != 0) {
              checkAppendMsg(&local_118,"incremental_vacuum enabled with a max rootpage of zero");
            }
            lVar9 = param_3[1];
            if ((int)param_5 < 1) goto LAB_0043c920;
LAB_0043c490:
            *(ulong *)(lVar9 + 0x30) = *(ulong *)(lVar9 + 0x30) & 0xffffffffffdfffff;
            lVar9 = 0;
            do {
              if ((int)local_fc == 0) break;
              uVar6 = param_4[lVar9];
              if (uVar6 != 0) {
                if ((*(char *)((long)param_3 + 0x21) != '\0' && bVar10) && (uVar6 != 1)) {
                  checkPtrmap(&local_118,uVar6,1,0);
                  uVar6 = param_4[lVar9];
                }
                checkTreePage(&local_118,uVar6,local_120);
              }
              lVar9 = lVar9 + 1;
            } while ((int)lVar9 < (int)param_5);
            *(undefined8 *)(param_3[1] + 0x30) = uVar1;
            if (bVar10) goto LAB_0043c718;
          }
          else {
            if (0 < (int)param_5) {
              uVar6 = 0;
              puVar4 = param_4;
              if ((param_5 & 1) == 0) goto LAB_0043c680;
              uVar6 = *param_4;
              puVar4 = param_4 + 1;
              if (uVar6 == 0) {
                uVar6 = 0;
              }
              for (; puVar4 != param_4 + (int)param_5; puVar4 = puVar4 + 2) {
LAB_0043c680:
                if (uVar6 < *puVar4) {
                  uVar6 = *puVar4;
                }
                if (uVar6 < puVar4[1]) {
                  uVar6 = puVar4[1];
                }
              }
              uVar8 = *(uint *)(*(long *)(param_3[3] + 0x50) + 0x34);
              if (uVar6 == (uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 |
                           uVar8 << 0x18)) {
                lVar9 = param_3[1];
              }
              else {
                checkAppendMsg(&local_118,"max rootpage (%d) disagrees with header (%d)");
                lVar9 = param_3[1];
              }
              goto LAB_0043c490;
            }
            uVar6 = *(uint *)(*(long *)(param_3[3] + 0x50) + 0x34);
            if (uVar6 != 0) {
              checkAppendMsg(&local_118,"max rootpage (%d) disagrees with header (%d)",0,
                             uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 |
                             uVar6 << 0x18);
            }
            lVar9 = param_3[1];
LAB_0043c920:
            *(undefined8 *)(lVar9 + 0x30) = uVar1;
LAB_0043c718:
            uVar6 = 1;
            if (local_100 != 0) {
              do {
                if ((int)local_fc == 0) break;
                uVar8 = 1 << ((byte)uVar6 & 7);
                if ((*(byte *)((long)local_108 + (ulong)(uVar6 >> 3)) & uVar8) == 0) {
                  uVar7 = 0;
                  if (1 < uVar6) {
                    iVar2 = (uVar6 - 2) - (uVar6 - 2) % (*(uint *)(param_3 + 7) / 5 + 1);
                    uVar7 = iVar2 + 2;
                    if (uVar7 == sqlite3PendingByte / *(uint *)((long)param_3 + 0x34) + 1) {
                      uVar7 = iVar2 + 3;
                    }
                  }
                  if (((uVar7 != uVar6) || (*(char *)((long)param_3 + 0x21) == '\0')) &&
                     (checkAppendMsg(&local_118,"Page %d is never used",uVar6),
                     (*(byte *)((long)local_108 + (ulong)(uVar6 >> 3)) & uVar8) != 0))
                  goto LAB_0043c730;
                }
                else {
LAB_0043c730:
                  uVar8 = 0;
                  if (1 < uVar6) {
                    iVar2 = (uVar6 - 2) - (uVar6 - 2) % (*(uint *)(param_3 + 7) / 5 + 1);
                    uVar8 = iVar2 + 2;
                    if (uVar8 == sqlite3PendingByte / *(uint *)((long)param_3 + 0x34) + 1) {
                      uVar8 = iVar2 + 3;
                    }
                  }
                  if ((uVar8 == uVar6) && (*(char *)((long)param_3 + 0x21) != '\0')) {
                    checkAppendMsg(&local_118,"Pointer map page %d is referenced",uVar6);
                  }
                }
                uVar6 = uVar6 + 1;
              } while (uVar6 <= local_100);
            }
          }
          lVar9 = local_c0;
        }
        else {
          lVar9 = param_3[1];
          if (0 < (int)param_5) goto LAB_0043c490;
          *(undefined8 *)(lVar9 + 0x30) = uVar1;
          lVar9 = local_c0;
        }
      }
    }
  }
  pcache1Free(lVar9);
  sqlite3_free(local_108);
  if (local_f4 == 0) {
    iVar2 = local_fc._4_4_;
  }
  else {
    if ((local_c4 & 0x400) != 0) {
      if (puStack_d8 != (undefined1 *)0x0) {
        sqlite3DbFreeNN(local_e0);
      }
      local_c4 = CONCAT11(local_c4._1_1_,(undefined1)local_c4) & 0xfbff;
    }
    local_d0 = 0;
    local_c8 = 0;
    puStack_d8 = (undefined1 *)0x0;
    iVar2 = local_fc._4_4_ + 1;
    local_fc = CONCAT44(iVar2,(int)local_fc);
  }
  *param_7 = iVar2;
  if (iVar2 == 0) {
    if (((local_c4 & 0x400) != 0) && (puStack_d8 != (undefined1 *)0x0)) {
      sqlite3DbFreeNN(local_e0);
      puVar5 = (undefined1 *)0x0;
      goto LAB_0043c587;
    }
  }
  else if (puStack_d8 != (undefined1 *)0x0) {
    puStack_d8[local_c8] = 0;
    if ((iStack_cc == 0) || ((local_c4 & 0x400) != 0)) {
      puVar5 = puStack_d8;
    }
    else {
      puVar5 = (undefined1 *)strAccumFinishRealloc(&local_e0);
    }
    goto LAB_0043c587;
  }
  puVar5 = (undefined1 *)0x0;
LAB_0043c587:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return puVar5;
}

