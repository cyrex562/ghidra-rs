
ulong sqlite3BtreeInsert(byte *param_1,ulong *param_2,uint param_3,int param_4)

{
  ushort uVar1;
  long lVar2;
  undefined4 *__src;
  undefined1 *puVar3;
  uint uVar4;
  byte bVar5;
  ushort uVar6;
  uint uVar7;
  int iVar8;
  void *pvVar9;
  undefined8 uVar10;
  long lVar11;
  undefined4 *__dest;
  long lVar12;
  ulong uVar13;
  int iVar14;
  byte *pbVar15;
  ulong uVar16;
  uint uVar17;
  long lVar18;
  ulong uVar19;
  uint uVar20;
  long in_FS_OFFSET;
  undefined8 uStack_e0;
  void *local_d8;
  uint *local_c0;
  uint local_a4;
  int local_84;
  uint local_80;
  uint local_7c;
  long local_78;
  ulong uStack_70;
  undefined8 local_68;
  undefined4 local_54;
  undefined4 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_84 = param_4;
  if (*param_1 == 4) {
    uVar16 = (ulong)*(uint *)(param_1 + 4);
  }
  else {
    lVar12 = *(long *)(param_1 + 8);
    bVar5 = param_1[1];
    lVar2 = *(long *)(lVar12 + 8);
    if ((bVar5 & 0x20) == 0) {
      lVar11 = *(long *)(param_1 + 0x80);
      if (lVar11 == 0) {
        lVar11 = lVar2;
        if (*(char *)(lVar12 + 0x13) != '\0') {
LAB_0045b0c5:
          iVar8 = *(int *)(param_1 + 0x50);
          uVar16 = param_2[1];
          *(undefined1 *)(lVar12 + 0x13) = 0;
          for (puVar3 = *(undefined1 **)(lVar11 + 0x10); puVar3 != (undefined1 *)0x0;
              puVar3 = *(undefined1 **)(puVar3 + 0x28)) {
            if ((((puVar3[1] & 0x10) != 0) &&
                (*(undefined1 *)(lVar12 + 0x13) = 1, iVar8 == *(int *)(puVar3 + 0x50))) &&
               (uVar16 == *(ulong *)(puVar3 + 0x30))) {
              *puVar3 = 1;
            }
          }
          bVar5 = param_1[1];
        }
        if ((bVar5 & 2) != 0) {
LAB_0045abe0:
          if (param_2[1] == *(ulong *)(param_1 + 0x30)) {
            if ((*(short *)(param_1 + 0x46) != 0) &&
               (*(int *)(param_1 + 0x40) == (int)param_2[5] + *(int *)((long)param_2 + 0x24))) {
              if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
                uVar16 = btreeOverwriteCell(param_1,param_2);
                return uVar16;
              }
              goto LAB_0045b402;
            }
            goto LAB_0045a83f;
          }
        }
        if (param_4 == 0) {
LAB_0045abfb:
          uStack_e0 = 0x45ac1f;
          uVar7 = sqlite3BtreeTableMoveto(param_1,param_2[1],param_3 >> 3 & 1,&local_84);
          uVar16 = (ulong)uVar7;
          if (uVar7 != 0) goto LAB_0045a9c0;
        }
      }
      else {
        if (param_4 != 0) goto LAB_0045a83f;
LAB_0045aa00:
        uVar16 = local_68;
        if ((param_3 & 2) == 0) {
          if ((ushort)param_2[4] == 0) {
            uStack_e0 = 0x45b14b;
            uVar7 = btreeMoveto(param_1,*param_2,param_2[1],param_3 >> 3 & 1,&local_84);
          }
          else {
            uStack_70 = param_2[3];
            local_68._0_3_ = (uint3)(ushort)param_2[4];
            uVar10 = local_68;
            local_68._7_1_ = SUB81(uVar16,7);
            local_68._0_7_ = (uint7)(uint6)uVar10;
            uStack_e0 = 0x45aa4c;
            local_78 = lVar11;
            uVar7 = sqlite3BtreeIndexMoveto(param_1,&local_78,&local_84);
          }
          uVar16 = (ulong)uVar7;
          if (uVar7 != 0) goto LAB_0045a9c0;
          if (local_84 != 0) goto LAB_0045a83f;
        }
        uStack_e0 = 0x45aa7c;
        getCellInfo(param_1);
        if (*(ulong *)(param_1 + 0x30) == param_2[1]) {
          local_54 = (undefined4)param_2[1];
          local_50 = 0;
          local_68 = *param_2;
          uVar7 = btreeOverwriteCell(param_1,&local_78);
          uVar16 = (ulong)uVar7;
          goto LAB_0045a9c0;
        }
      }
LAB_0045a83f:
      lVar12 = *(long *)(param_1 + 0x88);
      if (*(int *)(lVar12 + 0x14) < 0) {
        if (1 < *param_1) {
          uVar10 = 0x12320;
          goto LAB_0045ab4e;
        }
        uStack_e0 = 0x45ac44;
        iVar8 = btreeComputeFreeSpace(lVar12);
        if (iVar8 == 0) goto LAB_0045a852;
LAB_0045ab68:
        uVar16 = 0xb;
      }
      else {
LAB_0045a852:
        __src = *(undefined4 **)(lVar2 + 0x88);
        if ((param_3 & 0x80) == 0) {
          bVar5 = *(byte *)(lVar12 + 10);
          uVar7 = (uint)bVar5;
          pbVar15 = (byte *)((long)__src + (ulong)bVar5);
          if (*(char *)(lVar12 + 1) == '\0') {
            uVar19 = param_2[1];
            local_d8 = (void *)*param_2;
            uVar17 = (uint)uVar19;
            if (uVar17 < 0x80) {
              *pbVar15 = (byte)uVar19;
              iVar8 = 1;
            }
            else {
              uVar20 = (uint)bVar5;
              if (0x3fff < (ulong)(long)(int)uVar17) goto LAB_0045acc1;
              iVar8 = 2;
              *pbVar15 = (byte)((ulong)(long)(int)uVar17 >> 7) | 0x80;
              pbVar15[1] = (byte)uVar19 & 0x7f;
            }
          }
          else {
            uVar19 = (ulong)*(uint *)((long)param_2 + 0x24);
            local_d8 = (void *)param_2[2];
            uVar17 = (int)param_2[5] + *(uint *)((long)param_2 + 0x24);
            if (uVar17 < 0x80) {
              *pbVar15 = (byte)uVar17;
              iVar8 = 1;
            }
            else if ((ulong)(long)(int)uVar17 < 0x4000) {
              iVar8 = 2;
              *pbVar15 = (byte)((ulong)(long)(int)uVar17 >> 7) | 0x80;
              pbVar15[1] = (byte)uVar17 & 0x7f;
            }
            else {
              iVar8 = putVarint64();
            }
            uVar7 = (uint)bVar5 + iVar8;
            pbVar15 = (byte *)((long)(int)uVar7 + (long)__src);
            uVar16 = param_2[1];
            if (uVar16 < 0x80) {
              *pbVar15 = (byte)uVar16;
              iVar8 = 1;
            }
            else {
              uVar20 = uVar7;
              if (uVar16 < 0x4000) {
                pbVar15[1] = (byte)uVar16 & 0x7f;
                *pbVar15 = (byte)(uVar16 >> 7) | 0x80;
                iVar8 = 2;
              }
              else {
LAB_0045acc1:
                uVar7 = uVar20;
                iVar8 = putVarint64();
              }
            }
          }
          iVar8 = uVar7 + iVar8;
          pvVar9 = (void *)((long)iVar8 + (long)__src);
          iVar14 = (int)uVar19;
          if ((int)(uint)*(ushort *)(lVar12 + 0xe) < (int)uVar17) {
            lVar11 = *(long *)(lVar12 + 0x48);
            uVar6 = *(ushort *)(lVar12 + 0x10);
            uVar16 = (ulong)uVar6;
            local_7c = 0;
            uVar7 = (uVar17 - uVar6) % (*(int *)(lVar11 + 0x38) - 4U) + (uint)uVar6;
            if ((int)uVar7 <= (int)(uint)*(ushort *)(lVar12 + 0xe)) {
              uVar16 = (ulong)uVar7;
            }
            lVar18 = 0;
            iVar8 = iVar8 + (int)uVar16;
            local_a4 = iVar8 + 4;
            local_c0 = (uint *)((long)__src + (long)iVar8);
            uVar13 = uVar16;
            if ((int)uVar17 <= (int)uVar16) {
              uVar13 = (ulong)uVar17;
            }
            if ((int)uVar13 <= iVar14) goto LAB_0045ae45;
LAB_0045ad80:
            if ((int)uVar19 < 1) {
              uStack_e0 = 0x45ae6a;
              pvVar9 = memset(pvVar9,0,(long)(int)uVar13);
            }
            else {
              uVar13 = uVar19 & 0xffffffff;
              uStack_e0 = 0x45ad98;
              pvVar9 = memcpy(pvVar9,local_d8,(long)(int)uVar19);
            }
            do {
              uVar7 = local_7c;
              iVar8 = (int)uVar13;
              uVar17 = uVar17 - iVar8;
              if ((int)uVar17 < 1) {
                if (lVar18 == 0) {
                  local_7c = 0;
                }
                else {
                  uStack_e0 = 0x45afc5;
                  sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
                  local_7c = 0;
                }
                goto LAB_0045a8d0;
              }
              uVar20 = (int)uVar16 - iVar8;
              if (uVar20 == 0) {
                local_78 = 0;
                if (*(char *)(lVar11 + 0x21) != '\0') {
                  do {
                    uVar4 = local_7c;
                    local_7c = uVar4 + 1;
                    uVar20 = 0;
                    if (1 < local_7c) {
                      iVar14 = (uVar4 - 1) - (uVar4 - 1) % (*(uint *)(lVar11 + 0x38) / 5 + 1);
                      uVar20 = iVar14 + 2;
                      if (uVar20 == sqlite3PendingByte / *(uint *)(lVar11 + 0x34) + 1) {
                        uVar20 = iVar14 + 3;
                      }
                    }
                  } while ((uVar20 == local_7c) ||
                          (sqlite3PendingByte / *(uint *)(lVar11 + 0x34) == uVar4));
                }
                local_80 = allocateBtreePage(lVar11,&local_78,&local_7c,local_7c,0);
                uVar20 = local_7c;
                uVar16 = (ulong)local_80;
                if (*(char *)(lVar11 + 0x21) == '\0') {
                  if (local_80 == 0) {
LAB_0045ae81:
                    *local_c0 = uVar20 >> 0x18 | (uVar20 & 0xff0000) >> 8 | (uVar20 & 0xff00) << 8 |
                                uVar20 << 0x18;
                    if (lVar18 != 0) {
                      sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
                    }
                    local_c0 = *(uint **)(local_78 + 0x50);
                    *local_c0 = 0;
                    pvVar9 = (void *)(*(long *)(local_78 + 0x50) + 4);
                    uVar20 = *(int *)(lVar11 + 0x38) - 4;
                    lVar18 = local_78;
                    goto LAB_0045ae2b;
                  }
                }
                else if (local_80 == 0) {
                  ptrmapPut(lVar11,local_7c,4 - (uint)(uVar7 == 0));
                  uVar7 = local_80;
                  uVar16 = (ulong)local_80;
                  if (local_80 == 0) goto LAB_0045ae81;
                  if (local_78 != 0) {
                    sqlite3PagerUnrefNotNull(*(undefined8 *)(local_78 + 0x70));
                    uVar16 = (ulong)uVar7;
                  }
                }
                if (lVar18 != 0) {
                  sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar18 + 0x70));
                }
                goto LAB_0045a9c0;
              }
              pvVar9 = (void *)((long)pvVar9 + (long)iVar8);
LAB_0045ae2b:
              uVar16 = (ulong)uVar20;
              uVar7 = (int)uVar19 - iVar8;
              uVar19 = (ulong)uVar7;
              local_d8 = (void *)((long)local_d8 + (long)iVar8);
              uVar13 = uVar16;
              if ((int)uVar17 <= (int)uVar20) {
                uVar13 = (ulong)uVar17;
              }
              if ((int)uVar7 < (int)uVar13) goto LAB_0045ad80;
LAB_0045ae45:
              uStack_e0 = 0x45ae51;
              pvVar9 = memcpy(pvVar9,local_d8,(long)(int)uVar13);
            } while( true );
          }
          local_a4 = 4;
          if (3 < (int)(iVar8 + uVar17)) {
            local_a4 = iVar8 + uVar17;
          }
          pvVar9 = memcpy(pvVar9,local_d8,(long)iVar14);
          uStack_e0 = 0x45b2cf;
          memset((void *)((long)pvVar9 + (long)iVar14),0,(long)(int)(uVar17 - iVar14));
          local_7c = 0;
        }
        else {
          local_7c = 0;
          local_a4 = 4;
          if (3 < (int)*(uint *)(lVar2 + 0x90)) {
            local_a4 = *(uint *)(lVar2 + 0x90);
          }
          if ((*(char *)(lVar2 + 0x21) != '\0') &&
             ((int)(uint)*(ushort *)(lVar12 + 0xe) < (int)local_a4)) {
            uStack_e0 = 0x45a8b3;
            (**(code **)(lVar12 + 0x80))(lVar12,__src,&local_78);
            if ((uint)local_68 != local_68._4_2_) {
              uVar7 = *(uint *)((long)__src + (long)(int)local_a4 + -4);
              uStack_e0 = 0x45b180;
              ptrmapPut(lVar2,uVar7 >> 0x18 | (uVar7 & 0xff0000) >> 8 | (uVar7 & 0xff00) << 8 |
                              uVar7 << 0x18,3,*(undefined4 *)(lVar12 + 4),&local_7c);
              uVar16 = (ulong)local_7c;
              if (local_7c != 0) goto LAB_0045a9c0;
            }
          }
        }
LAB_0045a8d0:
        uVar6 = *(ushort *)(param_1 + 0x56);
        if (local_84 == 0) {
          uVar10 = 0x12344;
          if (*(ushort *)(lVar12 + 0x18) <= uVar6) goto LAB_0045ab4e;
          uVar7 = sqlite3PagerWrite(*(undefined8 *)(lVar12 + 0x70));
          uVar16 = (ulong)uVar7;
          if (uVar7 != 0) goto LAB_0045a9c0;
          uVar1 = *(ushort *)(*(long *)(lVar12 + 0x60) + (long)(int)((uint)uVar6 * 2));
          __dest = (undefined4 *)
                   ((ulong)((uVar1 << 8 | uVar1 >> 8) & *(ushort *)(lVar12 + 0x1a)) +
                   *(long *)(lVar12 + 0x50));
          if (*(char *)(lVar12 + 8) == '\0') {
            *__src = *__dest;
          }
          (**(code **)(lVar12 + 0x80))(lVar12,__dest,&local_78);
          if (local_68._4_2_ == (uint)local_68) {
            param_1[1] = param_1[1] & 0xfb;
            local_7c = 0;
            if ((local_a4 == local_68._6_2_) &&
               ((*(char *)(lVar2 + 0x21) == '\0' ||
                ((int)local_a4 < (int)(uint)*(ushort *)(lVar12 + 0x10))))) {
LAB_0045b370:
              if (__dest < (undefined4 *)
                           (*(long *)(lVar12 + 0x50) + 10 + (ulong)*(byte *)(lVar12 + 9))) {
                uVar10 = 0x1235f;
              }
              else {
                if ((ulong)((long)__dest + (long)(int)local_a4) <= *(ulong *)(lVar12 + 0x58)) {
                  memcpy(__dest,__src,(long)(int)local_a4);
                  uVar16 = 0;
                  goto LAB_0045a9c0;
                }
                uVar10 = 0x12362;
              }
LAB_0045ab4e:
              sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar10,
                          "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
              goto LAB_0045ab68;
            }
          }
          else {
            local_7c = clearCellOverflow_isra_0
                                 (*(undefined8 *)(lVar12 + 0x48),*(undefined8 *)(lVar12 + 0x58),
                                  __dest,local_68 & 0xffffffff,(uint)local_68._4_2_,local_68._6_2_);
            param_1[1] = param_1[1] & 0xfb;
            if (local_68._6_2_ == local_a4) {
              if ((local_68._4_2_ == (uint)local_68) &&
                 ((*(char *)(lVar2 + 0x21) == '\0' ||
                  ((int)local_a4 < (int)(uint)*(ushort *)(lVar12 + 0x10))))) goto LAB_0045b370;
            }
            uVar16 = (ulong)local_7c;
            if (local_7c != 0) goto LAB_0045a9c0;
          }
          uStack_e0 = 0x45a9a6;
          dropCell_part_0(lVar12,uVar6,local_68._6_2_,&local_7c);
          uVar16 = (ulong)local_7c;
          if (local_7c != 0) goto LAB_0045a9c0;
        }
        else if ((local_84 < 0) && (*(short *)(lVar12 + 0x18) != 0)) {
          uVar6 = uVar6 + 1;
          param_1[1] = param_1[1] & 0xfd;
          *(ushort *)(param_1 + 0x56) = uVar6;
        }
        insertCell(lVar12,uVar6,__src,local_a4,0,0);
        param_1[0x46] = 0;
        param_1[0x47] = 0;
        if (*(char *)(lVar12 + 0xc) == '\0') {
          uVar16 = (ulong)local_7c;
        }
        else {
          param_1[1] = param_1[1] & 0xfd;
          uVar7 = balance(param_1,uStack_e0,0,&local_7c);
          uVar16 = (ulong)uVar7;
          lVar12 = *(long *)(param_1 + 0x88);
          *(undefined1 *)(lVar12 + 0xc) = 0;
          *param_1 = 1;
          if (((param_3 & 2) != 0) && (uVar7 == 0)) {
            if (-1 < (char)param_1[0x54]) {
              if (param_1[0x54] != 0) {
                lVar12 = 0;
                do {
                  lVar2 = lVar12 * 8;
                  lVar12 = lVar12 + 1;
                  sqlite3PagerUnrefNotNull
                            (*(undefined8 *)(*(long *)(param_1 + lVar2 + 0x90) + 0x70));
                } while ((int)lVar12 < (int)(char)param_1[0x54]);
                lVar12 = *(long *)(param_1 + 0x88);
              }
              sqlite3PagerUnrefNotNull(*(undefined8 *)(lVar12 + 0x70));
              param_1[0x54] = 0xff;
            }
            if (*(long *)(param_1 + 0x80) == 0) {
LAB_0045b087:
              uVar16 = 0;
            }
            else {
              pvVar9 = (void *)sqlite3Malloc(param_2[1]);
              uVar16 = 7;
              *(void **)(param_1 + 0x18) = pvVar9;
              if (pvVar9 != (void *)0x0) {
                memcpy(pvVar9,(void *)*param_2,param_2[1]);
                goto LAB_0045b087;
              }
            }
            *param_1 = 3;
            *(ulong *)(param_1 + 0x48) = param_2[1];
          }
        }
      }
    }
    else {
      uStack_e0 = 0x45aae3;
      uVar7 = saveAllCursors_isra_0
                        (*(undefined8 *)(lVar2 + 0x10),*(undefined4 *)(param_1 + 0x50),param_1);
      uVar16 = (ulong)uVar7;
      if (uVar7 == 0) {
        if (param_4 == 0) {
          lVar11 = *(long *)(param_1 + 0x80);
          if (lVar11 != 0) goto LAB_0045aa00;
          if (*(char *)(lVar12 + 0x13) != '\0') {
LAB_0045b0c0:
            lVar11 = *(long *)(lVar12 + 8);
            goto LAB_0045b0c5;
          }
          if ((param_1[1] & 2) != 0) goto LAB_0045abe0;
          goto LAB_0045abfb;
        }
        uVar10 = 0x122bc;
        if (-1 < (char)param_1[0x54]) {
          if (*(long *)(param_1 + 0x80) == 0) {
            if (*(char *)(lVar12 + 0x13) != '\0') goto LAB_0045b0c0;
            if ((param_1[1] & 2) != 0) goto LAB_0045abe0;
          }
          goto LAB_0045a83f;
        }
        goto LAB_0045ab4e;
      }
    }
  }
LAB_0045a9c0:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar16;
  }
LAB_0045b402:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

