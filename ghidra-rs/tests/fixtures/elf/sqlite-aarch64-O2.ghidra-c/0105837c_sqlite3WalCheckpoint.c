
uint sqlite3WalCheckpoint
               (long param_1,long param_2,int param_3,code *param_4,undefined8 param_5,uint param_6,
               uint param_7,undefined8 param_8,undefined4 *param_9,undefined4 *param_10)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  undefined1 uVar6;
  bool bVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  uint uVar11;
  uint *dest;
  uint uVar12;
  int *piVar13;
  ulong uVar14;
  undefined2 *puVar15;
  uint uVar16;
  uint uVar17;
  ulong uVar18;
  uint uVar19;
  ulong uVar20;
  ulong uVar21;
  long lVar22;
  long lVar23;
  undefined8 *puVar24;
  ulong *puVar25;
  ushort *puVar26;
  bool bVar27;
  ulong uVar28;
  ulong uVar29;
  uint uVar30;
  long lVar31;
  ulong uVar32;
  long lVar33;
  long lVar34;
  int iVar35;
  ulong uVar36;
  ____u8 puVar37;
  ____u8 dest_00;
  int iVar38;
  ____const_u8 src;
  undefined1 uVar41;
  short sVar42;
  short sVar43;
  short sVar44;
  undefined8 uVar39;
  ulong uVar40;
  short sVar46;
  short sVar47;
  short sVar48;
  undefined8 uVar45;
  undefined8 local_210;
  undefined8 uStack_208;
  int local_16c;
  long local_168;
  long local_160;
  uint local_158;
  ulong local_150 [28];
  
  local_16c = 0;
  if (*(char *)(param_1 + 0x42) != '\0') {
    return 8;
  }
  iVar38 = param_3;
  if ((*(char *)(param_1 + 0x3f) == '\0') &&
     (uVar8 = (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),1,1,10),
     uVar8 != 0)) goto LAB_01058e48;
  *(undefined1 *)(param_1 + 0x41) = 1;
  if (param_3 != 0) {
    do {
      if (*(char *)(param_1 + 0x3f) != '\0') {
LAB_01058460:
        *(undefined1 *)(param_1 + 0x40) = 1;
        goto LAB_01058478;
      }
      uVar8 = (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,10);
      if ((param_4 == (code *)0x0) || (uVar8 != 5)) {
        if (uVar8 != 5) {
          if (uVar8 == 0) goto LAB_01058460;
          goto joined_r0x01058644;
        }
        break;
      }
      iVar9 = (*param_4)(param_5);
    } while (iVar9 != 0);
    param_4 = (code *)0x0;
  }
  iVar38 = 0;
LAB_01058478:
  uVar8 = walIndexReadHdr(param_1,&local_16c);
  if (local_16c != 0) {
    piVar13 = (int *)**(undefined8 **)(param_1 + 8);
    if (2 < *piVar13) {
      (**(code **)(piVar13 + 0x24))(*(undefined8 **)(param_1 + 8),0,0);
    }
  }
joined_r0x01058644:
  if (uVar8 != 0) goto LAB_01058e48;
  uVar16 = *(uint *)(param_1 + 0x58);
  uVar2 = CONCAT22(*(undefined2 *)(param_1 + 0x56),*(undefined2 *)(param_1 + 0x56)) & 0x1fe00;
  uVar20 = (ulong)uVar2;
  if ((uVar16 != 0) && (uVar2 != param_7)) {
    uVar8 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xfb26,&DAT_01004379);
    goto LAB_01058e48;
  }
  lVar31 = **(long **)(param_1 + 0x30);
  if (*(uint *)(lVar31 + 0x60) < uVar16) {
    uVar3 = *(uint *)(param_1 + 0x5c);
    uVar11 = 0;
    lVar33 = 1;
    do {
      uVar19 = *(uint *)(lVar31 + 100 + lVar33 * 4);
      if (uVar19 < uVar16) {
        do {
          if (*(char *)(param_1 + 0x3f) != '\0') {
LAB_010585c4:
            uVar8 = uVar16;
            if (lVar33 != 1) {
              uVar8 = 0xffffffff;
            }
            *(uint *)(lVar31 + 100 + lVar33 * 4) = uVar8;
            if (*(char *)(param_1 + 0x3f) == '\0') {
              (**(code **)(**(long **)(param_1 + 8) + 0x70))
                        (*(long **)(param_1 + 8),(int)lVar33 + 3,1,9);
            }
            uVar11 = 0;
            goto LAB_01058544;
          }
          uVar8 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                            (*(long **)(param_1 + 8),(int)lVar33 + 3,1,10);
          if ((param_4 == (code *)0x0) || (uVar8 != 5)) {
            if (uVar8 != 5) {
              if (uVar8 == 0) goto LAB_010585c4;
              goto LAB_01058e18;
            }
            param_4 = (code *)0x0;
            uVar11 = 5;
            uVar16 = uVar19;
            goto LAB_01058544;
          }
          iVar9 = (*param_4)(param_5);
        } while (iVar9 != 0);
        param_4 = (code *)0x0;
        uVar11 = 5;
        uVar16 = uVar19;
      }
LAB_01058544:
      lVar33 = lVar33 + 1;
    } while (lVar33 != 5);
    if (*(uint *)(lVar31 + 0x60) < uVar16) {
      iVar9 = *(int *)(lVar31 + 0x60);
      uVar8 = *(uint *)(param_1 + 0x58);
      iVar10 = sqlite3_initialize();
      if (iVar10 == 0) {
        uVar36 = (ulong)(uVar8 + 0x1000) + 0xffffffff021 >> 0xc;
        lVar34 = uVar36 << 0x20;
        lVar33 = (ulong)uVar8 * 2 + (lVar34 >> 0x1b);
        dest = (uint *)sqlite3Malloc(lVar33 + 0x28);
        if (dest != (uint *)0x0) {
          iVar35 = (int)uVar36;
          fastMemset((____u8)dest,0,lVar33 + 0x28);
          dest[1] = iVar35 + 1;
          iVar10 = sqlite3_initialize();
          if (iVar10 == 0) {
            uVar11 = uVar8;
            if (0xfff < uVar8) {
              uVar11 = 0x1000;
            }
            src = (____const_u8)sqlite3Malloc(uVar11 << 1);
          }
          else {
            src = (____const_u8)0x0;
          }
          bVar7 = src != (____const_u8)0x0;
          uVar11 = 0;
          if (bVar7) {
            iVar9 = (int)((ulong)(iVar9 + 0x1001) + 0xffffffff021 >> 0xc);
            if (iVar9 <= iVar35) {
              uVar32 = (ulong)iVar9;
              uVar21 = lVar34 >> 0x20;
              uVar36 = uVar32;
              if ((long)uVar32 <= (long)uVar21) {
                uVar36 = uVar21;
              }
              uStack_208 = 0x7000600050004;
              local_210 = 0x3000200010000;
              do {
                if (((long)*(int *)(param_1 + 0x28) <= (long)uVar32) ||
                   (lVar33 = *(long *)(*(long *)(param_1 + 0x30) + uVar32 * 8), lVar33 == 0)) {
                  uVar11 = walIndexPageRealloc(param_1,uVar32 & 0xffffffff,&local_160);
                  if (local_160 == 0) {
                    if (uVar11 < 2) {
                      uVar11 = 1;
                    }
                  }
                  else {
                    lVar34 = 0x88;
                    if (uVar32 != 0) {
                      lVar34 = 0;
                    }
                    lVar33 = local_160;
                    if (uVar11 == 0) goto LAB_010587f0;
                  }
                  bVar7 = false;
                  goto LAB_01058be4;
                }
                lVar34 = 0x88;
                if (uVar32 != 0) {
                  lVar34 = 0;
                }
LAB_010587f0:
                lVar33 = lVar33 + lVar34;
                uVar11 = 0;
                if (uVar32 != 0) {
                  uVar11 = (int)uVar32 * 0x1000 - 0x22;
                }
                uVar14 = (ulong)uVar11;
                uVar19 = uVar8 - uVar11;
                if (uVar32 != uVar21) {
                  uVar19 = (uint)(0x4000U - lVar34 >> 2);
                }
                uVar28 = (ulong)uVar19;
                local_158 = uVar11 | 1;
                lVar34 = (long)dest + uVar14 * 2 + (long)(int)dest[1] * 0x20 + 8;
                if ((int)uVar19 < 1) {
                  dest_00 = (____u8)0x0;
                  uVar17 = 0;
                  local_150[0xf] = 0;
                  local_150[0xe] = 0;
                  local_150[0x11] = 0;
                  local_150[0x10] = 0;
                  local_150[0x13] = 0;
                  local_150[0x12] = 0;
                  local_150[0x15] = 0;
                  local_150[0x14] = 0;
                  local_150[0x17] = 0;
                  local_150[0x16] = 0;
                  local_150[0x19] = 0;
                  local_150[0x18] = 0;
                  uVar12 = 1;
                  local_150[3] = 0;
                  local_150[2] = 0;
                  local_150[5] = 0;
                  local_150[4] = 0;
                  local_150[7] = 0;
                  local_150[6] = 0;
                  local_150[9] = 0;
                  local_150[8] = 0;
                  local_150[0xb] = 0;
                  local_150[10] = 0;
                  local_150[0xd] = 0;
                  local_150[0xc] = 0;
                  local_150[1] = 0;
                  local_150[0] = 0;
LAB_01058ab8:
                  uVar14 = (ulong)uVar12;
                  do {
                    puVar37 = dest_00;
                    if ((uVar19 >> (ulong)((uint)uVar14 & 0x1f) & 1) != 0) {
                      iVar9 = (int)local_150[uVar14 * 2];
                      puVar37 = (____u8)local_150[uVar14 * 2 + 1];
                      bVar7 = 0 < iVar9;
                      bVar27 = 0 < (int)uVar17;
                      if (((int)uVar17 < 1) && (iVar9 < 1)) {
                        uVar17 = 0;
                      }
                      else {
                        lVar22 = 0;
                        iVar10 = 0;
                        iVar35 = 0;
                        do {
                          if ((!bVar7) ||
                             ((bVar27 &&
                              (*(uint *)(lVar33 + (ulong)*(ushort *)(dest_00 + (long)iVar35 * 2) * 4
                                        ) <=
                               *(uint *)(lVar33 + (ulong)*(ushort *)(puVar37 + (long)iVar10 * 2) * 4
                                        ))))) {
                            puVar26 = (ushort *)(dest_00 + (long)iVar35 * 2);
                            iVar35 = iVar35 + 1;
                          }
                          else {
                            puVar26 = (ushort *)(puVar37 + (long)iVar10 * 2);
                            iVar10 = iVar10 + 1;
                          }
                          iVar4 = *(int *)(lVar33 + (ulong)*puVar26 * 4);
                          *(ushort *)(src + lVar22 * 2) = *puVar26;
                          if ((iVar10 < iVar9) &&
                             (*(int *)(lVar33 + (ulong)*(ushort *)(puVar37 + (long)iVar10 * 2) * 4)
                              == iVar4)) {
                            iVar10 = iVar10 + 1;
                          }
                          lVar22 = lVar22 + 1;
                          bVar7 = iVar10 < iVar9;
                          bVar27 = iVar35 < (int)uVar17;
                        } while ((iVar35 < (int)uVar17) || (iVar10 < iVar9));
                        uVar17 = (uint)lVar22;
                      }
                      memcpyFast(puVar37,src,(ulong)(uVar17 << 1));
                    }
                    uVar14 = uVar14 + 1;
                    dest_00 = puVar37;
                  } while ((int)uVar14 != 0xd);
                }
                else {
                  lVar22 = (long)(int)dest[1] * 0x20;
                  if (uVar19 < 4) {
                    uVar18 = 0;
LAB_01058930:
                    puVar15 = (undefined2 *)((long)dest + lVar22 + uVar18 * 2 + uVar14 * 2 + 8);
                    do {
                      *puVar15 = (short)uVar18;
                      uVar18 = uVar18 + 1;
                      puVar15 = puVar15 + 1;
                    } while (uVar28 != uVar18);
                  }
                  else if (uVar19 < 0x10) {
                    uVar29 = 0;
LAB_010588f0:
                    uVar18 = uVar28 & 0x7ffffffc;
                    uVar6 = (undefined1)uVar29;
                    lVar23 = uVar29 - uVar18;
                    uVar41 = (undefined1)(uVar29 >> 8);
                    uVar40 = CONCAT17(uVar41,CONCAT16(uVar6,CONCAT15(uVar41,CONCAT14(uVar6,CONCAT13(
                                                  uVar41,CONCAT12(uVar6,(short)uVar29)))))) |
                             0x3000200010000;
                    puVar25 = (ulong *)((long)dest + lVar22 + uVar29 * 2 + uVar14 * 2 + 8);
                    do {
                      *puVar25 = uVar40;
                      uVar40 = CONCAT26((short)(uVar40 >> 0x30) + 4,
                                        CONCAT24((short)(uVar40 >> 0x20) + 4,
                                                 CONCAT22((short)(uVar40 >> 0x10) + 4,
                                                          (short)uVar40 + 4)));
                      lVar23 = lVar23 + 4;
                      puVar25 = puVar25 + 1;
                    } while (lVar23 != 0);
                    if (uVar18 != uVar28) goto LAB_01058930;
                  }
                  else {
                    uVar18 = uVar28 & 0x7ffffff0;
                    puVar24 = (undefined8 *)((long)dest + lVar22 + uVar14 * 2 + 0x18);
                    uVar29 = uVar28 & 0x7ffffff0;
                    uVar39 = local_210;
                    uVar45 = uStack_208;
                    do {
                      sVar42 = (short)((ulong)uVar39 >> 0x10);
                      sVar43 = (short)((ulong)uVar39 >> 0x20);
                      sVar44 = (short)((ulong)uVar39 >> 0x30);
                      sVar46 = (short)((ulong)uVar45 >> 0x10);
                      sVar47 = (short)((ulong)uVar45 >> 0x20);
                      sVar48 = (short)((ulong)uVar45 >> 0x30);
                      uVar29 = uVar29 - 0x10;
                      puVar24[-1] = uVar45;
                      puVar24[-2] = uVar39;
                      puVar24[1] = CONCAT26(sVar48 + 8,
                                            CONCAT24(sVar47 + 8,
                                                     CONCAT22(sVar46 + 8,(short)uVar45 + 8)));
                      *puVar24 = CONCAT26(sVar44 + 8,
                                          CONCAT24(sVar43 + 8,CONCAT22(sVar42 + 8,(short)uVar39 + 8)
                                                  ));
                      uVar39 = CONCAT26(sVar44 + 0x10,
                                        CONCAT24(sVar43 + 0x10,
                                                 CONCAT22(sVar42 + 0x10,(short)uVar39 + 0x10)));
                      uVar45 = CONCAT26(sVar48 + 0x10,
                                        CONCAT24(sVar47 + 0x10,
                                                 CONCAT22(sVar46 + 0x10,(short)uVar45 + 0x10)));
                      puVar24 = puVar24 + 4;
                    } while (uVar29 != 0);
                    if (uVar18 != uVar28) {
                      uVar29 = uVar18;
                      if ((uVar19 & 0xc) == 0) goto LAB_01058930;
                      goto LAB_010588f0;
                    }
                  }
                  uVar14 = 0;
                  local_150[0xf] = 0;
                  local_150[0xe] = 0;
                  local_150[0x11] = 0;
                  local_150[0x10] = 0;
                  local_150[0x13] = 0;
                  local_150[0x12] = 0;
                  local_150[0x15] = 0;
                  local_150[0x14] = 0;
                  local_150[0x17] = 0;
                  local_150[0x16] = 0;
                  local_150[0x19] = 0;
                  local_150[0x18] = 0;
                  local_150[3] = 0;
                  local_150[2] = 0;
                  local_150[5] = 0;
                  local_150[4] = 0;
                  local_150[7] = 0;
                  local_150[6] = 0;
                  local_150[9] = 0;
                  local_150[8] = 0;
                  local_150[0xb] = 0;
                  local_150[10] = 0;
                  local_150[0xd] = 0;
                  local_150[0xc] = 0;
                  local_150[1] = 0;
                  local_150[0] = 0;
                  do {
                    uVar18 = 0;
                    uVar17 = 1;
                    dest_00 = (____u8)(lVar34 + uVar14 * 2);
                    if ((uVar14 & 1) != 0) {
                      puVar37 = dest_00;
                      do {
                        iVar9 = (int)local_150[uVar18 * 2];
                        dest_00 = (____u8)local_150[uVar18 * 2 + 1];
                        bVar7 = 0 < iVar9;
                        bVar27 = 0 < (int)uVar17;
                        if (((int)uVar17 < 1) && (iVar9 < 1)) {
                          uVar17 = 0;
                        }
                        else {
                          lVar22 = 0;
                          iVar10 = 0;
                          iVar35 = 0;
                          do {
                            if ((!bVar7) ||
                               ((bVar27 &&
                                (*(uint *)(lVar33 + (ulong)*(ushort *)(puVar37 + (long)iVar35 * 2) *
                                                    4) <=
                                 *(uint *)(lVar33 + (ulong)*(ushort *)(dest_00 + (long)iVar10 * 2) *
                                                    4))))) {
                              puVar26 = (ushort *)(puVar37 + (long)iVar35 * 2);
                              iVar35 = iVar35 + 1;
                            }
                            else {
                              puVar26 = (ushort *)(dest_00 + (long)iVar10 * 2);
                              iVar10 = iVar10 + 1;
                            }
                            iVar4 = *(int *)(lVar33 + (ulong)*puVar26 * 4);
                            *(ushort *)(src + lVar22 * 2) = *puVar26;
                            if ((iVar10 < iVar9) &&
                               (*(int *)(lVar33 + (ulong)*(ushort *)(dest_00 + (long)iVar10 * 2) * 4
                                        ) == iVar4)) {
                              iVar10 = iVar10 + 1;
                            }
                            lVar22 = lVar22 + 1;
                            bVar7 = iVar10 < iVar9;
                            bVar27 = iVar35 < (int)uVar17;
                          } while ((iVar35 < (int)uVar17) || (iVar10 < iVar9));
                          uVar17 = (uint)lVar22;
                        }
                        memcpyFast(dest_00,src,(ulong)(uVar17 << 1));
                        uVar12 = (int)uVar18 + 1;
                        uVar18 = (ulong)uVar12;
                        puVar37 = dest_00;
                      } while (((uint)uVar14 >> (ulong)(uVar12 & 0x1f) & 1) != 0);
                    }
                    uVar14 = uVar14 + 1;
                    local_150[uVar18 * 2 + 1] = (ulong)dest_00;
                    *(uint *)(local_150 + uVar18 * 2) = uVar17;
                  } while (uVar14 != uVar28);
                  uVar12 = (int)uVar18 + 1;
                  if (uVar12 < 0xd) goto LAB_01058ab8;
                }
                dest[uVar32 * 8 + 8] = uVar17;
                dest[uVar32 * 8 + 9] = uVar11 | 1;
                bVar7 = uVar32 != uVar36;
                *(long *)(dest + uVar32 * 8 + 4) = lVar34;
                *(long *)(dest + uVar32 * 8 + 6) = lVar33;
                uVar32 = uVar32 + 1;
              } while (bVar7);
              uVar11 = 0;
              bVar7 = true;
            }
          }
          else {
            uVar11 = 7;
          }
LAB_01058be4:
          if (src != (____const_u8)0x0) {
            if (sqlite3Config != 0) {
              iVar9 = (*DAT_01118580)(src);
              sqlite3Stat = sqlite3Stat - iVar9;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(src);
          }
          if (bVar7) {
            do {
              if (*(char *)(param_1 + 0x3f) != '\0') {
LAB_01058f00:
                uVar8 = *(uint *)(lVar31 + 0x60);
                uVar19 = param_6 >> 2 & 3;
                *(uint *)(lVar31 + 0x80) = uVar16;
                if ((uVar19 != 0) &&
                   (uVar11 = (**(code **)(**(long **)(param_1 + 0x10) + 0x28))
                                       (*(long **)(param_1 + 0x10),uVar19), uVar11 != 0))
                goto LAB_01058f7c;
                local_150[0] = uVar3 * uVar20;
                (**(code **)(**(long **)(param_1 + 8) + 0x50))(*(long **)(param_1 + 8),0x27,0);
                uVar11 = (**(code **)(**(long **)(param_1 + 8) + 0x30))
                                   (*(long **)(param_1 + 8),&local_168);
                if (uVar11 != 0) goto LAB_01058f7c;
                if (local_168 < (long)local_150[0]) {
                  if ((long)(local_168 + *(uint *)(param_1 + 0x58) * uVar20 + 0x10000) <
                      (long)local_150[0]) {
                    uVar11 = 0xb;
                    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xf41b,
                                &DAT_01004379);
                    goto LAB_01058f7c;
                  }
                  lVar33 = **(long **)(param_1 + 8);
                  if (lVar33 != 0) {
                    (**(code **)(lVar33 + 0x50))(*(long **)(param_1 + 8),5,local_150);
                  }
                }
                uVar36 = (ulong)dest[1];
                if ((int)dest[1] < 1) goto LAB_010591fc;
                uVar12 = 0;
                goto LAB_010590f0;
              }
              uVar11 = (**(code **)(**(long **)(param_1 + 8) + 0x70))
                                 (*(long **)(param_1 + 8),3,1,10);
              if ((param_4 == (code *)0x0) || (uVar11 != 5)) {
                if (uVar11 == 0) goto LAB_01058f00;
                goto LAB_01058ce4;
              }
              iVar9 = (*param_4)(param_5);
            } while (iVar9 != 0);
            goto joined_r0x0105860c;
          }
          if (sqlite3Config != 0) {
            iVar9 = (*DAT_01118580)(dest);
            sqlite3Stat = sqlite3Stat - iVar9;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(dest);
          goto LAB_01058ce0;
        }
      }
      uVar8 = 7;
      goto LAB_01058e48;
    }
LAB_01058ce0:
    dest = (uint *)0x0;
    goto LAB_01058ce4;
  }
  dest = (uint *)0x0;
joined_r0x0105860c:
  uVar8 = 0;
  goto joined_r0x0105860c;
  while( true ) {
    if (*(int *)(param_2 + 400) != 0) {
      uVar11 = 9;
      if (*(char *)(param_2 + 99) != '\0') {
        uVar11 = 7;
      }
      goto LAB_01058f7c;
    }
    if (((uVar8 < uVar12) && (uVar12 <= uVar16)) && (uVar17 <= uVar3)) {
      uVar11 = (**(code **)(**(long **)(param_1 + 0x10) + 0x10))
                         (*(long **)(param_1 + 0x10),param_8,uVar20,
                          (ulong)(uVar2 | 0x18) * (ulong)(uVar12 - 1) + 0x38);
      if ((uVar11 != 0) ||
         (uVar11 = (**(code **)(**(long **)(param_1 + 8) + 0x18))
                             (*(long **)(param_1 + 8),param_8,uVar20,uVar20 * (uVar17 - 1)),
         uVar11 != 0)) goto LAB_01058f7c;
      uVar36 = (ulong)dest[1];
    }
    if ((int)uVar36 < 1) break;
LAB_010590f0:
    uVar17 = 0xffffffff;
    uVar11 = *dest;
    uVar32 = uVar36;
    do {
      puVar1 = dest + (uVar32 - 1) * 8 + 2;
      uVar30 = *puVar1;
      if ((int)uVar30 < (int)puVar1[6]) {
        iVar9 = puVar1[6] - uVar30;
        puVar26 = (ushort *)(*(long *)(puVar1 + 2) + (long)(int)uVar30 * 2);
        do {
          uVar30 = uVar30 + 1;
          uVar5 = *(uint *)(*(long *)(puVar1 + 4) + (ulong)*puVar26 * 4);
          if (uVar11 < uVar5) {
            if (uVar5 < uVar17) {
              uVar12 = puVar1[7] + (uint)*puVar26;
              uVar17 = uVar5;
            }
            break;
          }
          iVar9 = iVar9 + -1;
          *puVar1 = uVar30;
          puVar26 = puVar26 + 1;
        } while (iVar9 != 0);
      }
      bVar7 = 1 < (long)uVar32;
      uVar32 = uVar32 - 1;
    } while (bVar7);
    *dest = uVar17;
    if (uVar17 == 0xffffffff) {
      uVar11 = 0;
      goto LAB_01058f7c;
    }
  }
LAB_010591fc:
  uVar11 = 0;
  *dest = 0xffffffff;
LAB_01058f7c:
  lVar33 = **(long **)(param_1 + 8);
  if (lVar33 != 0) {
    (**(code **)(lVar33 + 0x50))(*(long **)(param_1 + 8),0x25,0);
  }
  if ((uVar11 == 0) &&
     ((uVar16 != *(uint *)(**(long **)(param_1 + 0x30) + 0x10) ||
      ((uVar11 = (**(code **)(**(long **)(param_1 + 8) + 0x20))
                           (*(long **)(param_1 + 8),*(uint *)(param_1 + 0x5c) * uVar20), uVar11 == 0
       && ((uVar19 == 0 ||
           (uVar11 = (**(code **)(**(long **)(param_1 + 8) + 0x28))(*(long **)(param_1 + 8),uVar19),
           uVar11 == 0)))))))) {
    uVar11 = 0;
    *(uint *)(lVar31 + 0x60) = uVar16;
  }
  if (*(char *)(param_1 + 0x3f) == '\0') {
    (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),3,1,9);
  }
LAB_01058ce4:
  uVar8 = 0;
  if (uVar11 != 5) {
    uVar8 = uVar11;
  }
joined_r0x0105860c:
  if ((iVar38 != 0) && (uVar8 == 0)) {
    if (*(uint *)(param_1 + 0x58) <= *(uint *)(lVar31 + 0x60)) {
      if (iVar38 < 2) {
        uVar8 = 0;
        goto LAB_01058dc8;
      }
      sqlite3_randomness(4,local_150);
      do {
        if (*(char *)(param_1 + 0x3f) != '\0') {
LAB_01058d70:
          if (iVar38 == 3) {
            walRestartHdr(param_1,local_150[0] & 0xffffffff);
            uVar8 = (**(code **)(**(long **)(param_1 + 0x10) + 0x20))(*(long **)(param_1 + 0x10),0);
          }
          else {
            uVar8 = 0;
          }
          if (*(char *)(param_1 + 0x3f) == '\0') {
            (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),4,4,9);
          }
          goto LAB_01058dc8;
        }
        uVar8 = (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),4,4,10);
        if ((param_4 == (code *)0x0) || (uVar8 != 5)) {
          if (uVar8 == 0) goto LAB_01058d70;
          goto LAB_01058dc8;
        }
        iVar9 = (*param_4)(param_5);
      } while (iVar9 != 0);
    }
    uVar8 = 5;
  }
LAB_01058dc8:
  if (dest != (uint *)0x0) {
    if (sqlite3Config != 0) {
      iVar9 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar9;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(dest);
  }
LAB_01058e18:
  if ((uVar8 == 5) || (uVar8 == 0)) {
    if (param_9 != (undefined4 *)0x0) {
      *param_9 = *(undefined4 *)(param_1 + 0x58);
    }
    if (param_10 != (undefined4 *)0x0) {
      *param_10 = *(undefined4 *)(**(long **)(param_1 + 0x30) + 0x60);
    }
  }
LAB_01058e48:
  if (local_16c != 0) {
    *(undefined8 *)(param_1 + 0x70) = 0;
    *(undefined8 *)(param_1 + 0x68) = 0;
    *(undefined8 *)(param_1 + 0x60) = 0;
    *(undefined8 *)(param_1 + 0x58) = 0;
    *(undefined8 *)(param_1 + 0x50) = 0;
    *(undefined8 *)(param_1 + 0x48) = 0;
  }
  if (*(char *)(param_1 + 0x40) != '\0') {
    if (*(char *)(param_1 + 0x3f) == '\0') {
      (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),0,1,9);
    }
    *(undefined1 *)(param_1 + 0x40) = 0;
    *(undefined4 *)(param_1 + 0x7c) = 0;
    *(undefined1 *)(param_1 + 0x43) = 0;
  }
  if (*(char *)(param_1 + 0x41) != '\0') {
    if (*(char *)(param_1 + 0x3f) == '\0') {
      (**(code **)(**(long **)(param_1 + 8) + 0x70))(*(long **)(param_1 + 8),1,1,9);
    }
    *(undefined1 *)(param_1 + 0x41) = 0;
  }
  if (uVar8 == 0 && param_3 != iVar38) {
    uVar8 = 5;
  }
  return uVar8;
}

