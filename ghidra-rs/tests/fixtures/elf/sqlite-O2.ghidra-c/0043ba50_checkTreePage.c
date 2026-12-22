
int checkTreePage(long *param_1,int param_2,long *param_3,long param_4)

{
  undefined1 uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  long lVar5;
  long lVar6;
  bool bVar7;
  bool bVar8;
  uint uVar9;
  undefined1 *puVar10;
  ushort uVar11;
  ushort uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  int iVar16;
  uint uVar17;
  ushort *puVar18;
  uint *puVar19;
  uint uVar20;
  uint *puVar21;
  long lVar22;
  ulong uVar23;
  ulong uVar24;
  uint uVar25;
  long lVar26;
  long in_FS_OFFSET;
  bool bVar27;
  long local_d0;
  int local_b0;
  long local_70 [2];
  undefined1 *local_60;
  long local_58 [2];
  uint local_48;
  ushort local_44;
  ushort local_42;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_60 = (undefined1 *)0x0;
  local_70[0] = param_4;
  if (param_2 != 0) {
    lVar5 = param_1[5];
    lVar26 = *param_1;
    lVar6 = param_1[6];
    uVar3 = *(uint *)(lVar26 + 0x38);
    iVar13 = checkRef();
    if (iVar13 == 0) {
      *(int *)(param_1 + 6) = param_2;
      param_1[5] = (long)"Page %u: ";
      iVar13 = btreeGetPage(lVar26,param_2,&local_60,0);
      puVar10 = local_60;
      local_b0 = 0;
      if (iVar13 == 0) {
        uVar1 = *local_60;
        *local_60 = 0;
        iVar13 = btreeInitPage(local_60);
        if (iVar13 == 0) {
          iVar13 = btreeComputeFreeSpace(puVar10);
          if (iVar13 == 0) {
            bVar2 = puVar10[9];
            uVar24 = (ulong)bVar2;
            lVar22 = *(long *)(puVar10 + 0x50);
            param_1[5] = (long)"On tree page %u cell %d: ";
            uVar14 = CONCAT11(*(undefined1 *)(lVar22 + 5 + uVar24),
                              *(undefined1 *)(lVar22 + 6 + uVar24)) - 1 & 0xffff;
            uVar15 = (uint)CONCAT11(*(undefined1 *)(lVar22 + 3 + uVar24),
                                    *(undefined1 *)(lVar22 + 4 + uVar24));
            iVar13 = bVar2 + 0xc + (uint)(byte)puVar10[8] * -4;
            uVar9 = uVar15 - 1;
            if (puVar10[8] == 0) {
              uVar25 = *(uint *)(lVar22 + 8 + uVar24);
              uVar25 = uVar25 >> 0x18 | (uVar25 & 0xff0000) >> 8 | (uVar25 & 0xff00) << 8 |
                       uVar25 << 0x18;
              if (*(char *)(lVar26 + 0x21) != '\0') {
                param_1[5] = (long)"On page %u at right child: ";
                checkPtrmap(param_1,uVar25,5,param_2);
              }
              local_b0 = checkTreePage(param_1,uVar25,local_70,local_70[0]);
              bVar7 = false;
              puVar21 = (uint *)0x0;
            }
            else {
              puVar21 = (uint *)param_1[0xb];
              bVar7 = true;
              local_b0 = -1;
              *puVar21 = 0;
            }
            if (uVar9 == 0xffffffff) {
              *param_3 = local_70[0];
              param_1[5] = 0;
            }
            else {
              bVar8 = true;
              local_d0 = local_70[0];
              puVar18 = (ushort *)(lVar22 + (int)(iVar13 + uVar9 * 2));
              uVar25 = uVar9;
              do {
                if (*(int *)((long)param_1 + 0x1c) == 0) break;
                uVar11 = *puVar18;
                *(uint *)((long)param_1 + 0x34) = uVar25;
                puVar18 = puVar18 + -1;
                uVar11 = uVar11 << 8 | uVar11 >> 8;
                if (((uint)uVar11 < uVar14 + 1) || (uVar3 - 4 < (uint)uVar11)) {
                  checkAppendMsg(param_1,"Offset %d out of range %d..%d",uVar11,uVar14 + 1);
LAB_0043bed8:
                  bVar8 = false;
                }
                else {
                  puVar19 = (uint *)((ulong)uVar11 + lVar22);
                  (**(code **)(puVar10 + 0x80))(puVar10,puVar19,local_58);
                  if (uVar3 < (uint)local_42 + (uint)uVar11) {
                    checkAppendMsg(param_1,"Extends off end of page");
                    goto LAB_0043bed8;
                  }
                  if (puVar10[1] != '\0') {
                    if (bVar7) {
                      bVar7 = local_d0 < local_58[0];
                    }
                    else {
                      bVar7 = local_d0 <= local_58[0];
                    }
                    if (bVar7) {
                      checkAppendMsg(param_1,"Rowid %lld out of order");
                    }
                    bVar7 = false;
                    local_d0 = local_58[0];
                    local_70[0] = local_58[0];
                  }
                  if (local_44 < local_48) {
                    iVar16 = local_48 - local_44;
                    uVar20 = *(uint *)((long)puVar19 + ((ulong)local_42 - 4));
                    uVar20 = uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 | (uVar20 & 0xff00) << 8 |
                             uVar20 << 0x18;
                    if (*(char *)(lVar26 + 0x21) != '\0') {
                      checkPtrmap(param_1,uVar20,3,param_2);
                    }
                    checkList(param_1,0,uVar20,(iVar16 + -5 + uVar3) / (uVar3 - 4));
                  }
                  if (puVar10[8] == '\0') {
                    uVar20 = *puVar19;
                    uVar20 = uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 | (uVar20 & 0xff00) << 8 |
                             uVar20 << 0x18;
                    if (*(char *)(lVar26 + 0x21) != '\0') {
                      checkPtrmap(param_1,uVar20,5,param_2);
                    }
                    iVar16 = checkTreePage(param_1,uVar20,local_70,local_d0);
                    local_d0 = local_70[0];
                    if (iVar16 != local_b0) {
                      checkAppendMsg(param_1,"Child page depth differs");
                    }
                    bVar7 = false;
                    local_b0 = iVar16;
                  }
                  else {
                    btreeHeapInsert(puVar21,(uVar11 - 1) + (uint)local_42 | (uint)uVar11 << 0x10);
                  }
                }
                bVar27 = uVar25 != 0;
                uVar25 = uVar25 - 1;
              } while (bVar27);
              *param_3 = local_d0;
              param_1[5] = 0;
              if (!bVar8) {
                *puVar10 = uVar1;
                local_b0 = local_b0 + 1;
                goto LAB_0043be04;
              }
            }
            local_b0 = local_b0 + 1;
            if (0 < *(int *)((long)param_1 + 0x1c)) {
              if (puVar10[8] == '\0') {
                puVar21 = (uint *)param_1[0xb];
                *puVar21 = 0;
                if (uVar9 != 0xffffffff) {
                  lVar26 = (long)(int)uVar15 * 2;
                  puVar18 = (ushort *)(lVar22 + -2 + (long)iVar13 + lVar26);
                  do {
                    uVar11 = *puVar18;
                    puVar18 = puVar18 + -1;
                    uVar11 = uVar11 << 8 | uVar11 >> 8;
                    uVar12 = (**(code **)(puVar10 + 0x78))(puVar10,(ulong)uVar11 + lVar22);
                    btreeHeapInsert(puVar21,(uVar11 - 1) + (uint)uVar12 | (uint)uVar11 << 0x10);
                  } while ((ushort *)(lVar22 + -4 + (long)iVar13 + lVar26 + (ulong)uVar9 * -2) !=
                           puVar18);
                }
              }
              uVar11 = CONCAT11(*(undefined1 *)(lVar22 + 1 + uVar24),
                                *(undefined1 *)(lVar22 + 2 + uVar24));
              while (uVar9 = (uint)uVar11, uVar9 != 0) {
                lVar26 = (long)(int)uVar9;
                btreeHeapInsert(puVar21,(uVar9 - 1) +
                                        (uint)CONCAT11(*(undefined1 *)(lVar22 + 2 + lVar26),
                                                       *(undefined1 *)(lVar22 + 3 + lVar26)) |
                                        uVar9 << 0x10);
                uVar11 = CONCAT11(*(undefined1 *)(lVar22 + lVar26),
                                  *(undefined1 *)(lVar22 + 1 + lVar26));
              }
              uVar9 = *puVar21;
              if (uVar9 == 0) {
                uVar14 = (uVar3 - 1) - uVar14;
              }
              else {
                iVar13 = 0;
                do {
                  uVar15 = puVar21[1];
                  puVar21[1] = puVar21[uVar9];
                  puVar21[uVar9] = 0xffffffff;
                  uVar9 = *puVar21;
                  *puVar21 = uVar9 - 1;
                  if (1 < uVar9 - 1) {
                    uVar9 = puVar21[1];
                    uVar23 = 1;
                    uVar25 = 2;
                    while( true ) {
                      uVar20 = puVar21[uVar25];
                      uVar4 = puVar21[uVar25 + 1];
                      uVar17 = uVar25 + 1;
                      puVar19 = puVar21 + (uVar25 + 1);
                      if (uVar20 <= uVar4) {
                        uVar17 = uVar25;
                        puVar19 = puVar21 + uVar25;
                        uVar4 = uVar20;
                      }
                      if (uVar9 < uVar4) break;
                      puVar21[uVar23] = uVar4;
                      uVar25 = uVar17 * 2;
                      *puVar19 = uVar9;
                      if (*puVar21 < uVar25) break;
                      uVar23 = (ulong)uVar17;
                    }
                  }
                  uVar14 = uVar14 & 0xffff;
                  uVar25 = uVar15 >> 0x10;
                  if (uVar25 <= uVar14) {
                    checkAppendMsg(param_1,"Multiple uses for byte %u of page %u",uVar25,param_2);
                    if (*puVar21 == 0) goto LAB_0043c135;
                    goto LAB_0043be04;
                  }
                  uVar9 = *puVar21;
                  iVar13 = (iVar13 + -1 + uVar25) - uVar14;
                  uVar14 = uVar15;
                } while (uVar9 != 0);
                uVar14 = uVar15 & 0xffff;
LAB_0043c135:
                uVar14 = (iVar13 + -1 + uVar3) - uVar14;
              }
              bVar2 = *(byte *)(lVar22 + 7 + uVar24);
              if (bVar2 != uVar14) {
                checkAppendMsg(param_1,"Fragmentation of %d bytes reported as %d on page %u",uVar14,
                               bVar2,param_2);
              }
            }
          }
          else {
            checkAppendMsg(param_1,"free space corruption",0xb);
          }
        }
        else {
          checkAppendMsg(param_1,"btreeInitPage() returns error code %d",0xb);
        }
LAB_0043be04:
        sqlite3PagerUnrefNotNull(*(undefined8 *)(puVar10 + 0x70));
      }
      else {
        checkAppendMsg(param_1,"unable to get the page. error code=%d",iVar13);
        if (puVar10 != (undefined1 *)0x0) goto LAB_0043be04;
      }
      param_1[5] = lVar5;
      param_1[6] = lVar6;
      goto LAB_0043ba93;
    }
  }
  local_b0 = 0;
LAB_0043ba93:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_b0;
}

