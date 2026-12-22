
/* WARNING: Removing unreachable block (ram,0x00461abd) */
/* WARNING: Removing unreachable block (ram,0x00461ac9) */
/* WARNING: Removing unreachable block (ram,0x00461b47) */
/* WARNING: Removing unreachable block (ram,0x00461b4c) */
/* WARNING: Removing unreachable block (ram,0x00461b60) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int sqlite3WalCheckpoint
              (long param_1,long param_2,int param_3,undefined8 param_4,undefined8 param_5,
              int param_6,uint param_7,undefined8 param_8,undefined4 *param_9,undefined4 *param_10)

{
  long lVar1;
  undefined1 (*pauVar2) [16];
  char cVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  long lVar8;
  size_t __n;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  bool bVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  long lVar17;
  undefined1 (*pauVar18) [16];
  undefined1 (*pauVar19) [16];
  long lVar20;
  long lVar21;
  uint uVar22;
  uint uVar23;
  uint *puVar24;
  uint *puVar25;
  long *plVar26;
  long lVar27;
  ulong uVar28;
  uint uVar29;
  int iVar30;
  uint uVar31;
  long in_FS_OFFSET;
  bool bVar32;
  byte bVar33;
  undefined1 auVar37 [16];
  undefined1 auVar36 [16];
  undefined1 auVar35 [16];
  undefined1 auVar34 [16];
  undefined1 auVar41 [16];
  undefined1 auVar40 [16];
  undefined1 auVar39 [16];
  undefined1 auVar38 [16];
  undefined1 auVar45 [16];
  undefined1 auVar44 [16];
  undefined1 auVar43 [16];
  undefined1 auVar42 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined2 uVar48;
  undefined2 uVar49;
  undefined2 uVar50;
  int iVar51;
  undefined8 local_210;
  uint *local_1d8;
  uint *local_1c0;
  ulong local_1a8;
  uint local_144;
  long local_140;
  undefined4 local_138;
  undefined4 uStack_134;
  long local_130;
  uint local_128;
  uint local_118 [2];
  long local_110 [26];
  long local_40;
  
  bVar33 = 0;
  iVar12 = 8;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(char *)(param_1 + 0x42) != '\0') goto LAB_00461a59;
  if ((*(char *)(param_1 + 0x3f) == '\0') &&
     (iVar12 = (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),1,1,10),
     iVar12 != 0)) {
                    /* WARNING: Read-only address (ram,0x004c2e70) is written */
    bVar11 = true;
LAB_004619e4:
                    /* WARNING: Read-only address (ram,0x004c2e70) is written */
    if (*(char *)(param_1 + 0x40) != '\0') {
LAB_004619f9:
      if (*(char *)(param_1 + 0x3f) == '\0') {
        (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,9);
      }
      *(undefined1 *)(param_1 + 0x40) = 0;
      *(undefined4 *)(param_1 + 0x7c) = 0;
      *(undefined1 *)(param_1 + 0x43) = 0;
    }
    if (*(char *)(param_1 + 0x41) != '\0') {
      if (*(char *)(param_1 + 0x3f) == '\0') goto LAB_00461a30;
      goto LAB_00461a49;
    }
  }
  else {
    *(undefined1 *)(param_1 + 0x41) = 1;
    bVar11 = true;
    local_210 = param_4;
    if (param_3 != 0) {
      iVar12 = walBusyLock(param_1,param_4,param_5,0);
      if (iVar12 == 0) {
        *(undefined1 *)(param_1 + 0x40) = 1;
      }
      else {
        if (iVar12 != 5) goto LAB_004619e4;
        local_210 = 0;
        bVar11 = false;
        param_3 = 0;
      }
    }
    iVar12 = walIndexReadHdr(param_1);
    if (iVar12 == 0) {
                    /* WARNING: Read-only address (ram,0x004c2e70) is written */
      uVar29 = *(uint *)(param_1 + 0x58);
      if (uVar29 == 0) {
        if (param_3 == 0) {
          local_1d8 = (uint *)0x0;
        }
        else {
          local_1d8 = (uint *)0x0;
LAB_00461d84:
          if (1 < param_3) {
            iVar12 = sqlite3_initialize();
            if (iVar12 == 0) {
              sqlite3_randomness_part_0(4,&local_138);
            }
            iVar12 = walBusyLock(param_1,local_210,param_5,4,4);
            if (iVar12 == 0) {
              if (param_3 == 3) {
                walRestartHdr(param_1,local_138);
                iVar12 = (**(code **)(**(long **)(param_1 + 0x10) + 0x20))
                                   (*(long **)(param_1 + 0x10),0);
                bVar32 = iVar12 == 5 || iVar12 == 0;
                bVar11 = (bool)(bVar11 | iVar12 != 0);
                if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_004622b7;
              }
              else {
                bVar32 = true;
                if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_00461d8e;
              }
              (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),4,4,9);
            }
            else {
              bVar32 = iVar12 == 5;
              bVar11 = true;
            }
LAB_004622b7:
            sqlite3_free(local_1d8);
            if (bVar32) goto LAB_00461cd2;
            goto LAB_004619e4;
          }
        }
LAB_00461d8e:
        iVar12 = 0;
        sqlite3_free(local_1d8);
LAB_00461cd2:
        if (param_9 != (undefined4 *)0x0) {
          *param_9 = *(undefined4 *)(param_1 + 0x58);
        }
        if (param_10 != (undefined4 *)0x0) {
          *param_10 = *(undefined4 *)(**(long **)(param_1 + 0x30) + 0x60);
        }
        goto LAB_004619e4;
      }
      uVar23 = (*(ushort *)(param_1 + 0x56) & 1) << 0x10 | *(ushort *)(param_1 + 0x56) & 0xfe00;
      if (param_7 != uVar23) {
        bVar11 = true;
        iVar12 = 0xb;
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xfb26,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        goto LAB_004619e4;
      }
      lVar8 = **(long **)(param_1 + 0x30);
      if (uVar29 <= *(uint *)(lVar8 + 0x60)) {
        local_1d8 = (uint *)0x0;
LAB_00461f70:
        if (param_3 == 0) goto LAB_00461d8e;
LAB_00461ca8:
        if (*(uint *)(param_1 + 0x58) <= *(uint *)(lVar8 + 0x60)) goto LAB_00461d84;
        bVar11 = true;
        iVar12 = 5;
        sqlite3_free(local_1d8);
        goto LAB_00461cd2;
      }
      uVar5 = *(uint *)(param_1 + 0x5c);
      puVar24 = (uint *)(lVar8 + 0x68);
      iVar12 = 0;
      iVar30 = 1;
      do {
        uVar13 = *puVar24;
        if (uVar13 < uVar29) {
          iVar12 = walBusyLock(param_1,local_210,param_5,iVar30 + 3,1);
          if (iVar12 == 0) {
            uVar13 = 0xffffffff;
            if (iVar30 == 1) {
              uVar13 = uVar29;
            }
            *puVar24 = uVar13;
            if (*(char *)(param_1 + 0x3f) == '\0') {
              (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),iVar30 + 3,1,9)
              ;
            }
          }
          else {
            if (iVar12 != 5) {
              local_1d8 = (uint *)0x0;
              goto LAB_00462454;
            }
            local_210 = 0;
            uVar29 = uVar13;
          }
        }
        iVar30 = iVar30 + 1;
        puVar24 = puVar24 + 1;
      } while (iVar30 != 5);
      local_1d8 = (uint *)0x0;
      if (uVar29 <= *(uint *)(lVar8 + 0x60)) {
LAB_00461c85:
        if (iVar12 == 5) goto LAB_00461f70;
        bVar32 = iVar12 == 0;
        if ((param_3 != 0) && (bVar32)) goto LAB_00461ca8;
        bVar11 = (bool)(bVar11 | iVar12 != 0);
        goto LAB_004622b7;
      }
      iVar12 = *(int *)(lVar8 + 0x60);
      uVar13 = *(uint *)(param_1 + 0x58);
      iVar30 = sqlite3_initialize();
      if (iVar30 == 0) {
        iVar30 = (int)((ulong)(uVar13 + 0x1000) - 0xfdf >> 0xc);
        __n = ((long)iVar30 * 0x10 + 0x14 + (ulong)uVar13) * 2;
        local_1d8 = (uint *)sqlite3Malloc(__n);
        if (local_1d8 != (uint *)0x0) {
          memset(local_1d8,0,__n);
          local_1d8[1] = iVar30 + 1U;
          iVar14 = sqlite3_initialize();
          if (iVar14 == 0) {
            uVar16 = 0x1000;
            if (uVar13 < 0x1001) {
              uVar16 = uVar13;
            }
            lVar17 = sqlite3Malloc((ulong)uVar16 * 2);
            if (lVar17 == 0) goto LAB_0046275b;
            local_1a8 = (ulong)(iVar12 + 0x1001) - 0xfdf >> 0xc;
            iVar12 = (int)local_1a8;
            local_1a8 = local_1a8 & 0xffffffff;
            if ((int)(iVar30 + 1U) <= iVar12) {
              sqlite3_free(lVar17);
LAB_00462310:
              iVar30 = walBusyLock(param_1,local_210,param_5,3,1);
              iVar12 = iVar30;
              if (iVar30 == 0) {
                uVar13 = *(uint *)(lVar8 + 0x60);
                *(uint *)(lVar8 + 0x80) = uVar29;
                uVar16 = param_6 >> 2 & 3;
                if (uVar16 != 0) {
                  iVar14 = (**(code **)(**(long **)(param_1 + 0x10) + 0x28))
                                     (*(long **)(param_1 + 0x10),uVar16);
                  if (iVar14 == 0) goto LAB_00462469;
LAB_00462392:
                  plVar26 = *(long **)(param_1 + 8);
                  lVar17 = *plVar26;
                  iVar12 = iVar14;
                  if (lVar17 == 0) {
LAB_00462444:
                    if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_0046244a;
                  }
                  else {
LAB_004623a2:
                    (**(code **)(lVar17 + 0x50))(plVar26,0x25,0);
                    if (iVar12 != 0) goto LAB_00462444;
LAB_004623bf:
                    if ((*(uint *)(**(long **)(param_1 + 0x30) + 0x10) == uVar29) &&
                       ((iVar12 = (**(code **)(**(long **)(param_1 + 8) + 0x20))
                                            (*(long **)(param_1 + 8),
                                             (ulong)*(uint *)(param_1 + 0x5c) * (long)(int)uVar23),
                        iVar12 != 0 ||
                        ((uVar16 != 0 &&
                         (iVar12 = (**(code **)(**(long **)(param_1 + 8) + 0x28))(), iVar12 != 0))))
                       )) goto LAB_00462444;
                    *(uint *)(lVar8 + 0x60) = uVar29;
                    iVar12 = iVar30;
                    if (*(char *)(param_1 + 0x3f) != '\0') goto LAB_00461f70;
                  }
LAB_004623e4:
                  (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),3,1,9);
                  goto LAB_00461c85;
                }
LAB_00462469:
                lVar27 = (long)(int)uVar23;
                local_140 = (ulong)uVar5 * lVar27;
                plVar26 = *(long **)(param_1 + 8);
                lVar17 = 0;
                if (*plVar26 != 0) {
                  (**(code **)(*plVar26 + 0x50))(plVar26,0x27,0);
                  plVar26 = *(long **)(param_1 + 8);
                  lVar17 = *plVar26;
                }
                iVar12 = (**(code **)(lVar17 + 0x30))(plVar26,&local_138);
                iVar14 = iVar12;
                if (iVar12 != 0) goto LAB_00462392;
                if (local_140 <= CONCAT44(uStack_134,local_138)) {
LAB_00462520:
                  uVar22 = 0;
                  do {
                    uVar15 = local_1d8[1] - 1;
                    if ((int)uVar15 < 0) {
                      plVar26 = *(long **)(param_1 + 8);
                      *local_1d8 = 0xffffffff;
                      lVar17 = *plVar26;
                      if (lVar17 != 0) {
                        (**(code **)(lVar17 + 0x50))(plVar26,0x25,0);
                      }
                      goto LAB_004623bf;
                    }
                    uVar6 = *local_1d8;
                    uVar31 = 0xffffffff;
                    puVar24 = local_1d8 + (long)(int)uVar15 * 8 + 2;
                    do {
                      lVar17 = (long)(int)*puVar24;
                      if ((int)*puVar24 < (int)puVar24[6]) {
                        do {
                          uVar4 = *(ushort *)(*(long *)(puVar24 + 2) + lVar17 * 2);
                          uVar7 = *(uint *)(*(long *)(puVar24 + 4) + (ulong)uVar4 * 4);
                          if (uVar6 < uVar7) {
                            if (uVar7 < uVar31) {
                              uVar22 = (uint)uVar4 + puVar24[7];
                              uVar31 = uVar7;
                            }
                            break;
                          }
                          iVar14 = (int)lVar17;
                          lVar17 = lVar17 + 1;
                          *puVar24 = iVar14 + 1;
                        } while ((int)lVar17 < (int)puVar24[6]);
                      }
                      puVar24 = puVar24 + -8;
                    } while (puVar24 != local_1d8 + (long)(int)uVar15 * 8 + (ulong)uVar15 * -8 + -6)
                    ;
                    *local_1d8 = uVar31;
                    if (uVar31 == 0xffffffff) {
                      plVar26 = *(long **)(param_1 + 8);
                      lVar17 = *plVar26;
                      if (lVar17 != 0) goto LAB_004623a2;
                      goto LAB_004623bf;
                    }
                    if (*(int *)(param_2 + 400) != 0) {
                      plVar26 = *(long **)(param_1 + 8);
                      lVar17 = *plVar26;
                      if (*(char *)(param_2 + 99) == '\0') {
                        if (lVar17 == 0) {
                          cVar3 = *(char *)(param_1 + 0x3f);
                        }
                        else {
                          (**(code **)(lVar17 + 0x50))(plVar26,0x25,0);
                          cVar3 = *(char *)(param_1 + 0x3f);
                        }
                        if (cVar3 == '\0') {
                    /* WARNING: Read-only address (ram,0x004c2e70) is written */
                          iVar12 = 9;
                          goto LAB_004623e4;
                        }
                    /* WARNING: Read-only address (ram,0x004c2e70) is written */
                        iVar12 = 9;
                        goto LAB_00462454;
                      }
                      if (lVar17 == 0) {
                        cVar3 = *(char *)(param_1 + 0x3f);
                      }
                      else {
                        (**(code **)(lVar17 + 0x50))(plVar26,0x25,0);
                        cVar3 = *(char *)(param_1 + 0x3f);
                      }
                      if (cVar3 == '\0') {
                    /* WARNING: Read-only address (ram,0x004c2e70) is written */
                        iVar12 = 7;
                        goto LAB_004623e4;
                      }
                    /* WARNING: Read-only address (ram,0x004c2e70) is written */
                      iVar12 = 7;
                      goto LAB_00462454;
                    }
                  } while (((uVar29 < uVar22 || uVar22 <= uVar13) || (uVar5 < uVar31)) ||
                          ((iVar14 = (**(code **)(**(long **)(param_1 + 0x10) + 0x10))
                                               (*(long **)(param_1 + 0x10),param_8,uVar23,
                                                (ulong)(uVar22 - 1) * (long)(int)(uVar23 + 0x18) +
                                                0x38), iVar14 == 0 &&
                           (iVar14 = (**(code **)(**(long **)(param_1 + 8) + 0x18))
                                               (*(long **)(param_1 + 8),param_8,uVar23,
                                                (ulong)(uVar31 - 1) * lVar27), iVar14 == 0))));
                  goto LAB_00462392;
                }
                if (local_140 <=
                    (long)(CONCAT44(uStack_134,local_138) + 0x10000 +
                          (ulong)*(uint *)(param_1 + 0x58) * lVar27)) {
                  lVar17 = **(long **)(param_1 + 8);
                  if (lVar17 != 0) {
                    (**(code **)(lVar17 + 0x50))(*(long **)(param_1 + 8),5,&local_140);
                  }
                  goto LAB_00462520;
                }
                sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xf41b,
                            "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
                plVar26 = *(long **)(param_1 + 8);
                iVar12 = 0xb;
                lVar17 = *plVar26;
                if (lVar17 != 0) goto LAB_004623a2;
                iVar12 = 0xb;
                if (*(char *)(param_1 + 0x3f) == '\0') goto LAB_004623e4;
              }
              else {
LAB_0046244a:
                if (iVar12 == 5) goto LAB_00461f70;
              }
LAB_00462454:
              bVar11 = true;
              sqlite3_free(local_1d8);
              goto LAB_004619e4;
            }
            puVar24 = local_1d8 + (long)iVar12 * 8;
            while( true ) {
              iVar12 = walHashGet(param_1,local_1a8,&local_138);
              lVar27 = local_130;
              if (iVar12 != 0) break;
              if ((int)local_1a8 == iVar30) {
                uVar28 = (ulong)(uVar13 - local_128);
              }
              else {
                uVar28 = CONCAT44(uStack_134,local_138) - local_130 >> 2;
              }
              lVar1 = (long)local_1d8 + (long)(int)local_1d8[1] * 0x20 + 8 + (ulong)local_128 * 2;
              uVar16 = local_128 + 1;
              uVar22 = (uint)uVar28;
              if ((int)uVar22 < 1) {
                local_144 = 0;
                uVar15 = 1;
                local_140 = 0;
                puVar25 = local_118;
                for (lVar20 = 0x1a; lVar20 != 0; lVar20 = lVar20 + -1) {
                  puVar25[0] = 0;
                  puVar25[1] = 0;
                  puVar25 = puVar25 + ((ulong)bVar33 * -2 + 1) * 2;
                }
LAB_004621b7:
                puVar25 = local_118 + (ulong)uVar15 * 4;
                do {
                  if ((uVar22 >> (uVar15 & 0x1f) & 1) != 0) {
                    walMerge(lVar27,*(undefined8 *)(puVar25 + 2),*puVar25,&local_140,&local_144,
                             lVar17);
                  }
                  uVar15 = uVar15 + 1;
                  puVar25 = puVar25 + 4;
                } while (uVar15 != 0xd);
              }
              else {
                if (uVar22 - 1 < 7) {
                  uVar15 = 0;
LAB_00462087:
                  lVar20 = (long)(int)uVar15;
                  *(short *)(lVar1 + lVar20 * 2) = (short)uVar15;
                  lVar21 = lVar20 + 1;
                  if ((int)lVar21 < (int)uVar22) {
                    if ((~uVar15 + uVar22 & 1) != 0) {
                      *(short *)(lVar1 + lVar21 * 2) = (short)lVar21;
                      lVar21 = lVar20 + 2;
                      if ((int)uVar22 <= (int)lVar21) goto LAB_004620c6;
                    }
                    do {
                      *(short *)(lVar1 + lVar21 * 2) = (short)lVar21;
                      lVar20 = lVar21 + 1;
                      lVar21 = lVar21 + 2;
                      *(short *)(lVar1 + lVar20 * 2) = (short)lVar20;
                    } while ((int)lVar21 < (int)uVar22);
                  }
                }
                else {
                  pauVar2 = (undefined1 (*) [16])
                            ((long)local_1d8 +
                            ((ulong)local_128 + 4 + (long)(int)local_1d8[1] * 0x10) * 2);
                  pauVar18 = pauVar2;
                  auVar46 = _DAT_004c2e70;
                  do {
                    pauVar19 = pauVar18 + 1;
                    iVar12 = auVar46._0_4_ + 4;
                    iVar14 = auVar46._4_4_ + 4;
                    iVar51 = auVar46._8_4_ + 4;
                    auVar47._0_4_ = auVar46._0_4_ + 8;
                    auVar47._4_4_ = auVar46._4_4_ + 8;
                    auVar47._8_4_ = auVar46._8_4_ + 8;
                    auVar47._12_4_ = auVar46._12_4_ + 8;
                    auVar37._0_12_ = auVar46._0_12_;
                    auVar37._12_2_ = auVar46._6_2_;
                    auVar37._14_2_ = (short)((uint)iVar14 >> 0x10);
                    auVar36._12_4_ = auVar37._12_4_;
                    auVar36._0_10_ = auVar46._0_10_;
                    uVar49 = (undefined2)iVar14;
                    auVar36._10_2_ = uVar49;
                    auVar35._10_6_ = auVar36._10_6_;
                    auVar35._0_8_ = auVar46._0_8_;
                    auVar35._8_2_ = auVar46._4_2_;
                    uVar48 = (undefined2)((uint)iVar12 >> 0x10);
                    auVar9._2_8_ = auVar35._8_8_;
                    auVar9._0_2_ = uVar48;
                    auVar9._10_6_ = 0;
                    auVar42._0_2_ = auVar46._0_2_;
                    auVar34._12_4_ = 0;
                    auVar34._0_12_ = SUB1612(auVar9 << 0x30,4);
                    auVar34 = auVar34 << 0x20;
                    uVar50 = (undefined2)iVar51;
                    auVar41._0_12_ = auVar34._0_12_;
                    auVar41._12_2_ = uVar48;
                    auVar41._14_2_ = (short)((uint)iVar51 >> 0x10);
                    auVar40._12_4_ = auVar41._12_4_;
                    auVar40._0_10_ = auVar34._0_10_;
                    auVar40._10_2_ = auVar46._10_2_;
                    auVar39._10_6_ = auVar40._10_6_;
                    auVar39._0_8_ = auVar34._0_8_;
                    auVar39._8_2_ = auVar46._2_2_;
                    auVar10._2_8_ = auVar39._8_8_;
                    auVar10._0_2_ = uVar50;
                    auVar10._10_6_ = 0;
                    auVar38._12_4_ = 0;
                    auVar38._0_12_ = SUB1612(auVar10 << 0x30,4);
                    auVar38 = auVar38 << 0x20;
                    auVar45._0_12_ = auVar38._0_12_;
                    auVar45._12_2_ = uVar50;
                    auVar45._14_2_ = (short)(auVar46._12_4_ + 4);
                    auVar44._12_4_ = auVar45._12_4_;
                    auVar44._0_10_ = auVar38._0_10_;
                    auVar44._10_2_ = uVar49;
                    auVar43._10_6_ = auVar44._10_6_;
                    auVar43._0_8_ = auVar38._0_8_;
                    auVar43._8_2_ = (short)iVar12;
                    auVar42._8_8_ = auVar43._8_8_;
                    auVar42._6_2_ = auVar46._12_2_;
                    auVar42._4_2_ = auVar46._8_2_;
                    auVar42._2_2_ = auVar46._4_2_;
                    *pauVar18 = auVar42;
                    pauVar18 = pauVar19;
                    auVar46 = auVar47;
                  } while (pauVar2 + (uVar28 >> 3 & 0x1fffffff) != pauVar19);
                  if ((uVar28 & 7) != 0) {
                    uVar15 = uVar22 & 0xfffffff8;
                    goto LAB_00462087;
                  }
                }
LAB_004620c6:
                puVar25 = local_118;
                for (lVar20 = 0x1a; lVar20 != 0; lVar20 = lVar20 + -1) {
                  puVar25[0] = 0;
                  puVar25[1] = 0;
                  puVar25 = puVar25 + ((ulong)bVar33 * -2 + 1) * 2;
                }
                uVar15 = 0;
                lVar20 = lVar1;
                do {
                  local_1c0 = local_118;
                  local_144 = 1;
                  local_140 = lVar20;
                  if ((uVar15 & 1) == 0) {
                    uVar28 = 0;
                  }
                  else {
                    uVar28 = 0;
                    do {
                      uVar6 = *local_1c0;
                      puVar25 = local_1c0 + 2;
                      uVar31 = (int)uVar28 + 1;
                      uVar28 = (ulong)uVar31;
                      local_1c0 = local_1c0 + 4;
                      walMerge(lVar27,*(undefined8 *)puVar25,uVar6,&local_140,&local_144,lVar17);
                    } while ((uVar15 >> (uVar31 & 0x1f) & 1) != 0);
                  }
                  uVar15 = uVar15 + 1;
                  lVar20 = lVar20 + 2;
                  local_110[uVar28 * 2] = local_140;
                  local_118[uVar28 * 4] = local_144;
                } while (uVar15 != uVar22);
                uVar15 = (int)uVar28 + 1;
                if (uVar15 < 0xd) goto LAB_004621b7;
              }
              puVar24[8] = local_144;
              auVar46._8_8_ = lVar27;
              auVar46._0_8_ = lVar1;
              puVar24[9] = uVar16;
              *(undefined1 (*) [16])(puVar24 + 4) = auVar46;
              if (iVar30 <= (int)local_1a8) {
                sqlite3_free(lVar17);
                goto LAB_00462310;
              }
              local_1a8 = (ulong)((int)local_1a8 + 1);
              puVar24 = puVar24 + 8;
            }
            sqlite3_free(lVar17);
            sqlite3_free(local_1d8);
            local_1d8 = (uint *)0x0;
            if (iVar12 == 5) goto LAB_00461f70;
          }
          else {
LAB_0046275b:
            iVar12 = 7;
            sqlite3_free(0);
            sqlite3_free(local_1d8);
          }
          bVar11 = true;
          sqlite3_free(0);
          goto LAB_004619e4;
        }
      }
      bVar11 = true;
      iVar12 = 7;
      sqlite3_free(0);
      goto LAB_004619e4;
    }
    if (*(char *)(param_1 + 0x40) != '\0') {
      bVar11 = true;
      goto LAB_004619f9;
    }
    if (*(char *)(param_1 + 0x41) == '\0') goto LAB_00461a59;
    bVar11 = true;
    if (*(char *)(param_1 + 0x3f) != '\0') {
      *(undefined1 *)(param_1 + 0x41) = 0;
      goto LAB_00461a59;
    }
LAB_00461a30:
    (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),1,1,9);
LAB_00461a49:
    *(undefined1 *)(param_1 + 0x41) = 0;
  }
  if (!bVar11) {
    iVar12 = 5;
  }
LAB_00461a59:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar12;
}

