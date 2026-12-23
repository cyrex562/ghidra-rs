
ulong sqlite3BtreeInsert(byte *param_1,undefined8 *param_2,uint param_3,int param_4)

{
  byte bVar1;
  ushort uVar2;
  byte bVar3;
  int iVar4;
  undefined8 uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  byte *pbVar10;
  ____u8 puVar11;
  ulong uVar12;
  undefined8 uVar13;
  undefined4 uVar14;
  long lVar15;
  long lVar16;
  uint uVar17;
  undefined1 *puVar18;
  long lVar19;
  uint uVar20;
  ____const_u8 src;
  ____const_u8 src_00;
  int iVar21;
  uint uVar22;
  ulong uVar23;
  long lVar24;
  long lVar25;
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  ____const_u8 local_c8;
  long local_c0;
  long local_a0;
  undefined8 uStack_98;
  undefined1 local_90 [6];
  ushort uStack_8a;
  undefined4 local_7c;
  undefined4 uStack_78;
  int local_70;
  uint local_6c;
  uint local_68;
  uint local_64;
  
  if (*param_1 == 4) {
    uVar7 = *(uint *)(param_1 + 4);
    goto LAB_0106f374;
  }
  lVar19 = *(long *)(param_1 + 8);
  lVar24 = *(long *)(lVar19 + 8);
  local_70 = param_4;
  if ((param_1[1] >> 5 & 1) == 0) {
LAB_0106f41c:
    uVar13 = _local_90;
    if (*(long *)(param_1 + 0x80) == 0) {
      if (*(char *)(lVar19 + 0x13) != '\0') {
        iVar9 = *(int *)(param_1 + 0x50);
        lVar25 = param_2[1];
        *(undefined1 *)(lVar19 + 0x13) = 0;
        for (puVar18 = *(undefined1 **)(*(long *)(lVar19 + 8) + 0x10); puVar18 != (undefined1 *)0x0;
            puVar18 = *(undefined1 **)(puVar18 + 0x28)) {
          if (((((byte)puVar18[1] >> 4 & 1) != 0) &&
              (*(undefined1 *)(lVar19 + 0x13) = 1, *(int *)(puVar18 + 0x50) == iVar9)) &&
             (*(long *)(puVar18 + 0x30) == lVar25)) {
            *puVar18 = 1;
          }
        }
      }
      if (((param_1[1] >> 1 & 1) == 0) || (param_2[1] != *(long *)(param_1 + 0x30))) {
        if (param_4 == 0) {
          uVar7 = sqlite3BtreeTableMoveto(param_1,param_2[1],param_3 >> 3 & 1,&local_70);
          if (uVar7 != 0) goto LAB_0106f374;
          local_6c = 0;
        }
      }
      else if ((*(short *)(param_1 + 0x46) != 0) &&
              (*(int *)(param_1 + 0x40) == *(int *)(param_2 + 5) + *(int *)((long)param_2 + 0x24)))
      {
        uVar12 = btreeOverwriteCell(param_1,param_2);
        return uVar12;
      }
    }
    else {
      if (param_4 == 0 && (param_3 & 2) == 0) {
        if (*(ushort *)(param_2 + 4) == 0) {
          uVar7 = btreeMoveto(param_1,*param_2,param_2[1],param_3 >> 3 & 1,&local_70);
        }
        else {
          uStack_98 = param_2[3];
          local_90._0_3_ = CONCAT12(0,*(ushort *)(param_2 + 4));
          uVar5 = _local_90;
          uStack_8a._1_1_ = SUB81(uVar13,7);
          _local_90 = (uint7)(uint6)SUB86(uVar5,0);
          local_a0 = *(long *)(param_1 + 0x80);
          uVar7 = sqlite3BtreeIndexMoveto(param_1,&local_a0,&local_70);
        }
        if (uVar7 != 0) goto LAB_0106f374;
        local_6c = 0;
        param_4 = local_70;
      }
      if (param_4 == 0) {
        getCellInfo(param_1);
        if (*(long *)(param_1 + 0x30) == param_2[1]) {
          _local_90 = *param_2;
          local_7c = (undefined4)*(long *)(param_1 + 0x30);
          uStack_78 = 0;
          uVar7 = btreeOverwriteCell(param_1,&local_a0);
          goto LAB_0106f374;
        }
      }
    }
    lVar19 = *(long *)(param_1 + 0x88);
    if (*(int *)(lVar19 + 0x14) < 0) {
      if (1 < *param_1) {
        uVar13 = 0x12320;
        goto LAB_0106fcec;
      }
      uVar7 = btreeComputeFreeSpace(lVar19);
      if (uVar7 != 0) goto LAB_0106f374;
    }
    src = *(____const_u8 *)(lVar24 + 0x88);
    if (param_3 < 0x80) {
      bVar1 = *(byte *)(lVar19 + 10);
      if (*(char *)(lVar19 + 1) == '\0') {
        src_00 = (____const_u8)*param_2;
        uVar12 = param_2[1];
        uVar7 = (uint)uVar12;
        bVar3 = (byte)uVar12;
        if (uVar7 < 0x80) {
          src[bVar1] = bVar3;
          uVar7 = 1;
        }
        else {
          pbVar10 = src + bVar1;
          if ((ulong)(long)(int)uVar7 < 0x80) {
            *pbVar10 = bVar3;
            uVar7 = 1;
          }
          else if ((ulong)(long)(int)uVar7 >> 0xe == 0) {
            pbVar10[1] = bVar3 & 0x7f;
            *pbVar10 = (byte)(uVar7 >> 7) | 0x80;
            uVar7 = 2;
          }
          else {
            uVar7 = putVarint64(src + bVar1);
            uVar7 = uVar7 & 0xff;
          }
        }
        iVar9 = uVar7 + bVar1;
        uVar23 = uVar12 & 0xffffffff;
      }
      else {
        uVar7 = *(uint *)((long)param_2 + 0x24);
        src_00 = (____const_u8)param_2[2];
        uVar23 = (long)*(int *)(param_2 + 5) + (long)(int)uVar7;
        uVar8 = (uint)uVar23;
        if (uVar8 < 0x80) {
          src[bVar1] = (byte)uVar23;
          uVar8 = 1;
        }
        else if (uVar8 >> 0xe == 0) {
          (src + bVar1)[1] = (byte)uVar23 & 0x7f;
          src[bVar1] = (byte)(uVar8 >> 7) | 0x80;
          uVar8 = 2;
        }
        else {
          uVar8 = putVarint64(src + bVar1,uVar23);
          uVar8 = uVar8 & 0xff;
        }
        uVar12 = param_2[1];
        uVar8 = uVar8 + bVar1;
        pbVar10 = src + uVar8;
        if (uVar12 < 0x80) {
          *pbVar10 = (byte)uVar12;
          iVar9 = 1;
        }
        else if (uVar12 >> 0xe == 0) {
          pbVar10[1] = (byte)uVar12 & 0x7f;
          iVar9 = 2;
          *pbVar10 = (byte)((uint)uVar12 >> 7) | 0x80;
        }
        else {
          iVar9 = putVarint64(src + uVar8);
        }
        uVar12 = (ulong)uVar7;
        iVar9 = iVar9 + uVar8;
      }
      iVar21 = (int)uVar23;
      puVar11 = src + iVar9;
      if ((int)(uint)*(ushort *)(lVar19 + 0xe) < iVar21) {
        lVar25 = *(long *)(lVar19 + 0x48);
        uVar2 = *(ushort *)(lVar19 + 0x10);
        uVar8 = iVar21 - (uint)uVar2;
        local_c0 = 0;
        local_68 = 0;
        uVar7 = *(int *)(lVar25 + 0x38) - 4;
        uVar17 = 0;
        if (uVar7 != 0) {
          uVar17 = uVar8 / uVar7;
        }
        uVar7 = (uVar8 - uVar17 * uVar7) + (uint)uVar2;
        uVar8 = (uint)uVar2;
        if ((int)uVar7 <= (int)(uint)*(ushort *)(lVar19 + 0xe)) {
          uVar8 = uVar7;
        }
        lVar16 = (long)iVar9 + (long)(int)uVar8;
        uVar17 = (int)lVar16 + 4;
        local_c8 = src + lVar16;
LAB_0106f860:
        do {
          uVar22 = (uint)uVar23;
          uVar7 = uVar22;
          if ((int)uVar8 <= (int)uVar22) {
            uVar7 = uVar8;
          }
          uVar20 = (uint)uVar12;
          if ((int)uVar20 < (int)uVar7) {
            if ((int)uVar20 < 1) {
              fastMemset(puVar11,0,(long)(int)uVar7);
            }
            else {
              memcpyFast(puVar11,src_00,uVar12 & 0xffffffff);
              uVar7 = uVar20;
            }
          }
          else {
            memcpyFast(puVar11,src_00,(long)(int)uVar7);
          }
          uVar6 = local_68;
          uVar23 = (ulong)(uVar22 - uVar7);
          if ((int)(uVar22 - uVar7) < 1) goto LAB_0106fae0;
          uVar8 = uVar8 - uVar7;
          uVar12 = (ulong)(uVar20 - uVar7);
          puVar11 = puVar11 + (int)uVar7;
          src_00 = src_00 + (int)uVar7;
          if (uVar8 == 0) {
            local_a0 = 0;
            if (*(char *)(lVar25 + 0x21) != '\0') {
LAB_0106f918:
              do {
                uVar7 = local_68;
                local_68 = uVar7 + 1;
                if (local_68 < 2) {
                  if (local_68 == 0) goto LAB_0106f918;
                }
                else {
                  uVar8 = 0;
                  if (*(uint *)(lVar25 + 0x34) != 0) {
                    uVar8 = sqlite3PendingByte / *(uint *)(lVar25 + 0x34);
                  }
                  uVar22 = *(uint *)(lVar25 + 0x38) / 5 + 1;
                  uVar20 = 0;
                  if (uVar22 != 0) {
                    uVar20 = (uVar7 - 1) / uVar22;
                  }
                  iVar9 = 2;
                  if (uVar20 * uVar22 + 1 == uVar8) {
                    iVar9 = 3;
                  }
                  if (local_68 == iVar9 + uVar20 * uVar22) goto LAB_0106f918;
                }
                uVar8 = 0;
                if (*(uint *)(lVar25 + 0x34) != 0) {
                  uVar8 = sqlite3PendingByte / *(uint *)(lVar25 + 0x34);
                }
              } while (uVar7 == uVar8);
              local_68 = uVar7 + 1;
            }
            uVar7 = allocateBtreePage(lVar25,&local_a0,&local_68,local_68,0);
            uVar8 = local_68;
            local_64 = uVar7;
            if ((*(char *)(lVar25 + 0x21) == '\0') || (uVar7 != 0)) {
              if (uVar7 == 0) goto LAB_0106f9ec;
            }
            else {
              uVar14 = 3;
              if (uVar6 != 0) {
                uVar14 = 4;
              }
              ptrmapPut(lVar25,local_68,uVar14,uVar6,&local_64);
              uVar7 = local_64;
              if (local_64 == 0) {
LAB_0106f9ec:
                auVar26._4_4_ = uVar8;
                auVar26._0_4_ = uVar8;
                auVar26._8_4_ = uVar8;
                auVar26._12_4_ = uVar8;
                auVar27._8_8_ = 0xfffffff8;
                auVar27._0_8_ = 0xfffffff0ffffffe8;
                auVar27 = NEON_ushl(auVar26,auVar27,4);
                *(uint *)local_c8 =
                     CONCAT13(auVar27[0xc],CONCAT12(auVar27[8],CONCAT11(auVar27[4],auVar27[0])));
                if (local_c0 != 0) {
                  lVar16 = *(long *)(local_c0 + 0x70);
                  if ((*(ushort *)(lVar16 + 0x34) >> 5 & 1) == 0) {
                    sqlite3PcacheRelease();
                  }
                  else {
                    lVar15 = *(long *)(lVar16 + 0x28);
                    *(int *)(lVar15 + 0x98) = *(int *)(lVar15 + 0x98) + -1;
                    *(undefined8 *)(lVar16 + 0x20) = *(undefined8 *)(lVar15 + 0xa8);
                    *(long *)(lVar15 + 0xa8) = lVar16;
                    (**(code **)(**(long **)(lVar15 + 0x48) + 0x90))
                              (*(long **)(lVar15 + 0x48),
                               *(long *)(lVar15 + 0xc0) * (ulong)(*(int *)(lVar16 + 0x30) - 1),
                               *(undefined8 *)(lVar16 + 8));
                  }
                }
                local_c8 = *(____const_u8 *)(local_a0 + 0x50);
                local_c8[0] = 0;
                local_c8[1] = 0;
                local_c8[2] = 0;
                local_c8[3] = 0;
                local_c0 = local_a0;
                puVar11 = (____u8)(*(long *)(local_a0 + 0x50) + 4);
                uVar8 = *(int *)(lVar25 + 0x38) - 4;
                goto LAB_0106f860;
              }
              if (local_a0 != 0) {
                lVar25 = *(long *)(local_a0 + 0x70);
                if ((*(ushort *)(lVar25 + 0x34) >> 5 & 1) == 0) {
                  sqlite3PcacheRelease();
                }
                else {
                  lVar16 = *(long *)(lVar25 + 0x28);
                  *(int *)(lVar16 + 0x98) = *(int *)(lVar16 + 0x98) + -1;
                  *(undefined8 *)(lVar25 + 0x20) = *(undefined8 *)(lVar16 + 0xa8);
                  *(long *)(lVar16 + 0xa8) = lVar25;
                  (**(code **)(**(long **)(lVar16 + 0x48) + 0x90))
                            (*(long **)(lVar16 + 0x48),
                             *(long *)(lVar16 + 0xc0) * (ulong)(*(int *)(lVar25 + 0x30) - 1),
                             *(undefined8 *)(lVar25 + 8));
                }
              }
            }
            if (local_c0 != 0) {
              lVar25 = *(long *)(local_c0 + 0x70);
              if ((*(ushort *)(lVar25 + 0x34) >> 5 & 1) == 0) {
                sqlite3PcacheRelease();
              }
              else {
                lVar16 = *(long *)(lVar25 + 0x28);
                *(int *)(lVar16 + 0x98) = *(int *)(lVar16 + 0x98) + -1;
                *(undefined8 *)(lVar25 + 0x20) = *(undefined8 *)(lVar16 + 0xa8);
                *(long *)(lVar16 + 0xa8) = lVar25;
                (**(code **)(**(long **)(lVar16 + 0x48) + 0x90))
                          (*(long **)(lVar16 + 0x48),
                           *(long *)(lVar16 + 0xc0) * (ulong)(*(int *)(lVar25 + 0x30) - 1),
                           *(undefined8 *)(lVar25 + 8));
              }
            }
            goto LAB_0106fb70;
          }
        } while( true );
      }
      iVar4 = (int)uVar12;
      uVar17 = iVar21 + iVar9;
      if ((int)uVar17 < 5) {
        uVar17 = 4;
      }
      memcpyFast(puVar11,src_00,(long)iVar4);
      fastMemset(puVar11 + iVar4,0,(long)(iVar21 - iVar4));
      goto LAB_0106fb6c;
    }
    uVar17 = *(uint *)(lVar24 + 0x90);
    local_6c = 0;
    if ((int)uVar17 < 5) {
      uVar17 = 4;
    }
    if ((*(char *)(lVar24 + 0x21) != '\0') && (*(ushort *)(lVar19 + 0xe) < uVar17)) {
      (**(code **)(lVar19 + 0x80))(lVar19,src,&local_a0);
      if (local_90._0_4_ == (uint)(ushort)local_90._4_2_) {
        uVar7 = 0;
      }
      else {
        uVar7 = (*(uint *)(src + ((ulong)uVar17 - 4)) & 0xff00ff00) >> 8 |
                (*(uint *)(src + ((ulong)uVar17 - 4)) & 0xff00ff) << 8;
        ptrmapPut(lVar24,uVar7 >> 0x10 | uVar7 << 0x10,3,*(undefined4 *)(lVar19 + 4),&local_6c);
        uVar7 = local_6c;
      }
      goto LAB_0106fb74;
    }
    goto LAB_0106fb78;
  }
  pbVar10 = *(byte **)(lVar24 + 0x10);
  if (pbVar10 == (byte *)0x0) {
LAB_0106f404:
    param_1[1] = param_1[1] & 0xdf;
  }
  else {
    iVar9 = *(int *)(param_1 + 0x50);
    do {
      if ((pbVar10 != param_1) && ((iVar9 == 0 || (*(int *)(pbVar10 + 0x50) == iVar9)))) {
        uVar7 = saveCursorsOnList(pbVar10,iVar9,param_1);
        if (uVar7 != 0) goto LAB_0106f374;
        local_6c = 0;
        if (param_4 == 0) goto LAB_0106f41c;
        goto LAB_0106f414;
      }
      pbVar10 = *(byte **)(pbVar10 + 0x28);
    } while (pbVar10 != (byte *)0x0);
    if (param_1 != (byte *)0x0) goto LAB_0106f404;
  }
  local_6c = 0;
  if (param_4 == 0) goto LAB_0106f41c;
LAB_0106f414:
  local_6c = 0;
  if (-1 < (char)param_1[0x54]) goto LAB_0106f41c;
  uVar13 = 0x122bc;
LAB_0106fcec:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar13,&DAT_01004379);
  uVar7 = 0xb;
  goto LAB_0106f374;
LAB_0106fae0:
  if (local_c0 == 0) {
    uVar7 = 0;
  }
  else {
    lVar25 = *(long *)(local_c0 + 0x70);
    if ((*(ushort *)(lVar25 + 0x34) >> 5 & 1) == 0) {
      sqlite3PcacheRelease();
    }
    else {
      lVar16 = *(long *)(lVar25 + 0x28);
      *(int *)(lVar16 + 0x98) = *(int *)(lVar16 + 0x98) + -1;
      *(undefined8 *)(lVar25 + 0x20) = *(undefined8 *)(lVar16 + 0xa8);
      *(long *)(lVar16 + 0xa8) = lVar25;
      (**(code **)(**(long **)(lVar16 + 0x48) + 0x90))
                (*(long **)(lVar16 + 0x48),
                 *(long *)(lVar16 + 0xc0) * (ulong)(*(int *)(lVar25 + 0x30) - 1),
                 *(undefined8 *)(lVar25 + 8));
    }
LAB_0106fb6c:
    uVar7 = 0;
  }
LAB_0106fb70:
  local_6c = uVar7;
LAB_0106fb74:
  if (uVar7 != 0) goto LAB_0106f374;
LAB_0106fb78:
  uVar2 = *(ushort *)(param_1 + 0x56);
  uVar12 = (ulong)uVar2;
  if (local_70 == 0) {
    if ((uint)*(ushort *)(lVar19 + 0x18) <= (uint)uVar2) {
      uVar13 = 0x12344;
      goto LAB_0106fcec;
    }
    uVar7 = sqlite3PagerWrite(*(undefined8 *)(lVar19 + 0x70));
    if (uVar7 != 0) goto LAB_0106f374;
    puVar18 = (undefined1 *)(*(long *)(lVar19 + 0x60) + uVar12 * 2);
    puVar11 = (____u8)(*(long *)(lVar19 + 0x50) +
                      (ulong)(CONCAT11(*puVar18,puVar18[1]) & *(ushort *)(lVar19 + 0x1a)));
    if (*(char *)(lVar19 + 8) == '\0') {
      *(undefined4 *)src = *(undefined4 *)puVar11;
    }
    (**(code **)(lVar19 + 0x80))(lVar19,puVar11,&local_a0);
    if (local_90._0_4_ == (uint)(ushort)local_90._4_2_) {
      local_6c = 0;
    }
    else {
      local_6c = clearCellOverflow(lVar19,puVar11,&local_a0);
    }
    param_1[1] = param_1[1] & 0xfb;
    if (uVar17 == uStack_8a) {
      if ((local_90._0_4_ == (uint)(ushort)local_90._4_2_) &&
         ((*(char *)(lVar24 + 0x21) == '\0' || (uVar17 < *(ushort *)(lVar19 + 0x10))))) {
        if (puVar11 < (____u8)(*(long *)(lVar19 + 0x50) + (ulong)*(byte *)(lVar19 + 9) + 10)) {
          uVar13 = 0x1235f;
        }
        else {
          if (puVar11 + uVar17 <= *(____u8 *)(lVar19 + 0x58)) {
            memcpyFast(puVar11,src,(ulong)uVar17);
            uVar7 = 0;
            goto LAB_0106f374;
          }
          uVar13 = 0x12362;
        }
        goto LAB_0106fcec;
      }
    }
    dropCell(lVar19,uVar12,uStack_8a,&local_6c);
    uVar7 = local_6c;
    if (local_6c != 0) goto LAB_0106f374;
  }
  else if ((local_70 < 0) && (*(short *)(lVar19 + 0x18) != 0)) {
    uVar7 = uVar2 + 1;
    uVar12 = (ulong)(uVar7 & 0xffff);
    *(short *)(param_1 + 0x56) = (short)uVar7;
    param_1[1] = param_1[1] & 0xfd;
  }
  insertCell(lVar19,uVar12,src,uVar17,0,0,&local_6c);
  param_1[0x46] = 0;
  param_1[0x47] = 0;
  if (*(char *)(lVar19 + 0xc) == '\0') {
    uVar7 = local_6c;
    goto LAB_0106f374;
  }
  param_1[1] = param_1[1] & 0xfd;
  uVar7 = balance(param_1);
  *(undefined1 *)(*(long *)(param_1 + 0x88) + 0xc) = 0;
  *param_1 = 1;
  if (((param_3 >> 1 & 1) == 0) || (uVar7 != 0)) goto LAB_0106f374;
  btreeReleaseAllCursorPages(param_1);
  if (*(long *)(param_1 + 0x80) == 0) {
LAB_0106fc28:
    uVar7 = 0;
  }
  else {
    puVar11 = (____u8)sqlite3Malloc(param_2[1]);
    *(____u8 *)(param_1 + 0x18) = puVar11;
    if (puVar11 != (____u8)0x0) {
      memcpyFast(puVar11,(____const_u8)*param_2,param_2[1]);
      goto LAB_0106fc28;
    }
    uVar7 = 7;
  }
  *param_1 = 3;
  *(undefined8 *)(param_1 + 0x48) = param_2[1];
LAB_0106f374:
  return (ulong)uVar7;
}

