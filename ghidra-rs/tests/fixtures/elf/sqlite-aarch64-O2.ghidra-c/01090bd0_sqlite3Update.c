
void sqlite3Update(long *param_1,int *param_2,int *param_3,long param_4,uint param_5,long param_6)

{
  ____u8 puVar1;
  ____u8 dest;
  ____u8 puVar2;
  long *plVar3;
  byte bVar4;
  char cVar5;
  ushort uVar6;
  bool bVar7;
  bool bVar8;
  bool bVar9;
  short sVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  uint uVar14;
  int iVar15;
  int iVar16;
  undefined4 uVar17;
  uint uVar18;
  uint uVar19;
  int iVar20;
  long *plVar21;
  ____u8 dest_00;
  long *plVar22;
  undefined8 uVar23;
  char *pcVar24;
  short sVar25;
  undefined4 uVar26;
  uint uVar27;
  undefined8 *puVar28;
  ulong uVar29;
  long lVar30;
  long *extraout_x8;
  int *piVar31;
  undefined1 *puVar32;
  long lVar33;
  byte *pbVar34;
  uint uVar35;
  byte *pbVar36;
  long lVar37;
  long lVar38;
  long lVar39;
  long lVar40;
  char cVar41;
  int iVar42;
  ulong uVar43;
  int iVar44;
  int iVar45;
  long *plVar46;
  int local_1fc;
  long *local_1f8;
  long *local_1f0;
  int local_1e4;
  long local_1e0;
  int local_1c0;
  ulong local_1b8;
  int local_1ac;
  uint local_1a0;
  uint local_180;
  int local_164;
  uint local_13c;
  undefined4 local_138;
  int local_134;
  undefined8 local_130;
  uint local_e0;
  uint local_dc;
  long *local_d8;
  int *piStack_d0;
  long local_c8;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 local_a0;
  code *pcStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 local_80;
  ____u8 puStack_78;
  
  lVar40 = *param_1;
  local_e0 = 0;
  if (((int)param_1[6] != 0) || (*(char *)(lVar40 + 99) != '\0')) goto LAB_01090c10;
  if (*(long *)(param_2 + 2) == 0) {
    piVar31 = param_2 + 4;
  }
  else {
    lVar33 = -0x100000000;
    plVar21 = (long *)(*(long *)(lVar40 + 0x20) + 0x18);
    do {
      lVar38 = *plVar21;
      lVar33 = lVar33 + 0x100000000;
      plVar21 = plVar21 + 4;
    } while (lVar38 != *(long *)(param_2 + 2));
    piVar31 = (int *)(*(long *)(lVar40 + 0x20) + (lVar33 >> 0x1b));
  }
  plVar21 = (long *)sqlite3LocateTable(param_1,0,*(undefined8 *)(param_2 + 6),*(undefined8 *)piVar31
                                      );
  lVar33 = *(long *)(param_2 + 10);
  if ((lVar33 != 0) &&
     (((lVar38 = *param_1, lVar38 != 0 && (*(long *)(lVar38 + 0x2f8) != 0)) ||
      (iVar20 = *(int *)(lVar33 + 0x2c) + -1, *(int *)(lVar33 + 0x2c) = iVar20, iVar20 == 0)))) {
    deleteTable(lVar38,lVar33);
  }
  *(long **)(param_2 + 10) = plVar21;
  if (plVar21 == (long *)0x0) goto LAB_01090c10;
  *(int *)((long)plVar21 + 0x2c) = *(int *)((long)plVar21 + 0x2c) + 1;
  if ((*(ushort *)((long)param_2 + 0x45) >> 1 & 1) != 0) {
    puVar28 = (undefined8 *)plVar21[2];
    if (puVar28 != (undefined8 *)0x0) {
LAB_01090d1c:
      pbVar34 = (byte *)*puVar28;
      pbVar36 = *(byte **)(param_2 + 0x1a);
      do {
        bVar4 = *pbVar34;
        if (bVar4 == *pbVar36) {
          if (bVar4 == 0) {
            *(undefined8 **)(param_2 + 0x1c) = puVar28;
            goto LAB_01090d88;
          }
        }
        else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar36]) goto LAB_01090d58;
        pbVar34 = pbVar34 + 1;
        pbVar36 = pbVar36 + 1;
      } while( true );
    }
LAB_01090d60:
    sqlite3ErrorMsg(param_1,"no such index: %s",*(byte **)(param_2 + 0x1a),0);
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
    goto LAB_01090c10;
  }
LAB_01090d88:
  if (plVar21[0xc] == 0) {
    iVar20 = -0x8000;
  }
  else {
    iVar20 = -1;
    plVar22 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
    do {
      lVar33 = *plVar22;
      iVar20 = iVar20 + 1;
      plVar22 = plVar22 + 4;
    } while (lVar33 != plVar21[0xc]);
  }
  lVar33 = sqlite3TriggersExist(param_1,plVar21,0x80,param_3,&local_dc);
  if (*param_2 < 2) {
    iVar42 = 0;
  }
  else {
    iVar42 = *param_3;
  }
  cVar5 = *(char *)((long)plVar21 + 0x3f);
  iVar11 = sqlite3ViewGetColumnNames(param_1,plVar21);
  if ((iVar11 != 0) || (iVar11 = sqlite3IsReadOnly(param_1,plVar21,local_dc), iVar11 != 0))
  goto LAB_01090c10;
  uVar18 = *(uint *)((long)param_1 + 0x34);
  iVar11 = uVar18 + 1;
  *(int *)((long)param_1 + 0x34) = iVar11;
  lVar38 = plVar21[2];
  if ((char)plVar21[6] < '\0') {
    if (lVar38 != 0) {
      lVar37 = lVar38;
      do {
        if ((*(ushort *)(lVar37 + 99) & 3) == 2) break;
        lVar37 = *(long *)(lVar37 + 0x28);
      } while (lVar37 != 0);
      goto LAB_01090e6c;
    }
    lVar37 = 0;
LAB_01090ea0:
    uVar19 = 0;
    uVar27 = uVar18;
  }
  else {
    lVar37 = 0;
LAB_01090e6c:
    if (lVar38 == 0) goto LAB_01090ea0;
    uVar19 = 0;
    uVar14 = uVar18 + 1;
    uVar35 = uVar18;
    do {
      bVar9 = lVar37 != lVar38;
      lVar38 = *(long *)(lVar38 + 0x28);
      uVar19 = uVar19 + 1;
      uVar27 = uVar14;
      if (bVar9) {
        uVar27 = uVar35;
      }
      uVar14 = uVar14 + 1;
      uVar35 = uVar27;
    } while (lVar38 != 0);
    *(uint *)((long)param_1 + 0x34) = uVar14;
  }
  if (param_6 != 0) {
    uVar27 = *(uint *)(param_6 + 0x4c);
    iVar11 = *(int *)(param_6 + 0x50);
    *(uint *)((long)param_1 + 0x34) = uVar18;
  }
  param_2[0x12] = uVar27;
  dest_00 = (____u8)sqlite3DbMallocRawNN
                              (lVar40,(ulong)uVar19 +
                                      (long)(int)(uVar19 + 1 + (int)*(short *)((long)plVar21 + 0x36)
                                                 ) * 4 + 2);
  if (dest_00 == (____u8)0x0) goto LAB_01090c10;
  puVar2 = dest_00 + (long)*(short *)((long)plVar21 + 0x36) * 4;
  dest = puVar2 + (ulong)uVar19 * 4 + 4;
  fastMemset(dest,1,(ulong)(uVar19 + 1));
  dest[uVar19 + 1] = 0;
  if (0 < (long)*(short *)((long)plVar21 + 0x36)) {
    fastMemset(dest_00,0xff,(long)*(short *)((long)plVar21 + 0x36) << 2);
  }
  uStack_b8 = 0;
  local_c0 = 0;
  uStack_a8 = 0;
  local_b0 = 0x200;
  local_d8 = param_1;
  piStack_d0 = param_2;
  local_c8 = param_6;
  plVar22 = (long *)sqlite3GetVdbe(param_1);
  if (plVar22 != (long *)0x0) {
    if (*param_3 < 1) {
      local_164 = 0;
      iVar13 = 0;
      local_130 = 0;
      local_138 = 0xffffffff;
    }
    else {
      lVar38 = 0;
      iVar13 = 0;
      local_130 = 0;
      local_164 = 0;
      local_138 = 0xffffffff;
      do {
        piVar31 = param_3 + lVar38 * 6 + 2;
        pbVar34 = *(byte **)(piVar31 + 2);
        if ((pbVar34 == (byte *)0x0) || (bVar4 = *pbVar34, bVar4 == 0)) {
          cVar41 = '\0';
        }
        else {
          cVar41 = '\0';
          do {
            uVar29 = (ulong)bVar4;
            pbVar34 = pbVar34 + 1;
            bVar4 = *pbVar34;
            cVar41 = sqlite3UpperToLower[uVar29] + cVar41;
          } while (bVar4 != 0);
        }
        if ((iVar42 == 0) &&
           (iVar12 = sqlite3ResolveExprNames(&local_d8,*(undefined8 *)piVar31), iVar12 != 0))
        goto LAB_010925f0;
        uVar17 = (undefined4)lVar38;
        if (0 < (long)*(short *)((long)plVar21 + 0x36)) {
          lVar30 = plVar21[1];
          uVar29 = 0;
          do {
            plVar46 = (long *)(lVar30 + uVar29 * 0x10);
            if (*(char *)((long)plVar46 + 0xb) == cVar41) {
              lVar39 = 0;
              do {
                bVar4 = *(byte *)(*plVar46 + lVar39);
                if (bVar4 == *(byte *)(*(long *)(piVar31 + 2) + lVar39)) {
                  if (bVar4 == 0) {
                    if (uVar29 == (long)*(short *)((long)plVar21 + 0x34)) {
                      local_130 = *(undefined8 *)piVar31;
                      iVar13 = 1;
                      local_138 = uVar17;
                    }
                    else if ((lVar37 == 0) || ((*(ushort *)((long)plVar46 + 0xe) & 1) == 0)) {
                      if ((*(ushort *)((long)plVar46 + 0xe) & 0x60) != 0) {
                        sqlite3ErrorMsg(param_1,"cannot UPDATE generated column \"%s\"");
                        goto LAB_010925f0;
                      }
                    }
                    else {
                      local_164 = 1;
                    }
                    uVar43 = uVar29 & 0xffffffff;
                    *(undefined4 *)(dest_00 + uVar29 * 4) = uVar17;
                    pcVar24 = *(char **)(lVar30 + uVar43 * 0x10);
                    goto LAB_01091140;
                  }
                }
                else if (sqlite3UpperToLower[bVar4] !=
                         sqlite3UpperToLower[*(byte *)(*(long *)(piVar31 + 2) + lVar39)]) break;
                lVar39 = lVar39 + 1;
              } while( true );
            }
            uVar29 = uVar29 + 1;
          } while (uVar29 != (long)*(short *)((long)plVar21 + 0x36));
        }
        uVar23 = *(undefined8 *)(piVar31 + 2);
        if ((lVar37 != 0) || (iVar13 = sqlite3IsRowid(uVar23), iVar13 == 0)) {
          sqlite3ErrorMsg(param_1,"no such column: %s",uVar23);
          *(undefined1 *)((long)param_1 + 0x1d) = 1;
          goto LAB_010925f0;
        }
        local_130 = *(undefined8 *)piVar31;
        iVar13 = 1;
        uVar43 = 0xffffffffffffffff;
        pcVar24 = "ROWID";
        local_138 = uVar17;
LAB_01091140:
        lVar30 = *param_1;
        if (((*(code **)(lVar30 + 0x1f0) != (code *)0x0) && (*(char *)(lVar30 + 0xc5) == '\0')) &&
           (*(char *)((long)param_1 + 0x10c) == '\0')) {
          uVar14 = (**(code **)(lVar30 + 0x1f0))
                             (*(undefined8 *)(lVar30 + 0x1f8),0x17,*plVar21,pcVar24,
                              *(undefined8 *)(*(long *)(lVar40 + 0x20) + (long)iVar20 * 0x20),
                              param_1[0x2a]);
          if (uVar14 == 1) {
            pcVar24 = "not authorized";
            uVar17 = 0x17;
          }
          else {
            if ((uVar14 & 0xfffffffd) == 0) {
              if (uVar14 == 2) {
                puVar1 = dest_00 + uVar43 * 4;
                puVar1[0] = 0xff;
                puVar1[1] = 0xff;
                puVar1[2] = 0xff;
                puVar1[3] = 0xff;
              }
              goto LAB_01090fcc;
            }
            uVar17 = 1;
            pcVar24 = "authorizer malfunction";
          }
          sqlite3ErrorMsg(param_1,pcVar24);
          *(undefined4 *)(param_1 + 3) = uVar17;
          goto LAB_010925f4;
        }
LAB_01090fcc:
        lVar38 = lVar38 + 1;
      } while (lVar38 < *param_3);
    }
    if ((*(byte *)(plVar21 + 6) & 0x60) != 0) {
      sVar25 = *(short *)((long)plVar21 + 0x36);
      do {
        if (sVar25 < 1) break;
        lVar30 = 0;
        lVar38 = 0;
        bVar9 = false;
        do {
          if ((*(int *)(dest_00 + lVar38 * 4) < 0) &&
             ((*(ushort *)(plVar21[1] + lVar30 + 0xe) & 0x60) != 0)) {
            uVar6 = *(ushort *)(plVar21[1] + lVar30 + 0xc);
            if (((uVar6 == 0) ||
                ((*(char *)((long)plVar21 + 0x3f) != '\0' ||
                 (piVar31 = (int *)plVar21[10], piVar31 == (int *)0x0)))) ||
               (*piVar31 < (int)(uint)uVar6)) {
              uVar14 = 0;
            }
            else {
              local_a0 = 0;
              uStack_88 = 0;
              uStack_90 = 0;
              local_80 = 0;
              pcStack_98 = checkConstraintExprNode;
              uVar14 = 0;
              puStack_78 = dest_00;
              if (*(long *)(piVar31 + (ulong)uVar6 * 6 + -4) != 0) {
                walkExpr(&local_a0,*(long *)(piVar31 + (ulong)uVar6 * 6 + -4));
                uVar14 = (uint)((ulong)local_80 >> 0x20) & 0xffff;
              }
            }
            uVar35 = uVar14 & 0xfffffffd;
            if (iVar13 != 0) {
              uVar35 = uVar14;
            }
            if (uVar35 != 0) {
              bVar9 = true;
              puVar1 = dest_00 + lVar38 * 4;
              puVar1[0] = 0x9f;
              puVar1[1] = 0x86;
              puVar1[2] = 1;
              puVar1[3] = 0;
            }
          }
          sVar25 = *(short *)((long)plVar21 + 0x36);
          lVar38 = lVar38 + 1;
          lVar30 = lVar30 + 0x10;
        } while (lVar38 < sVar25);
      } while (bVar9);
    }
    iVar12 = iVar13 + local_164;
    *(ulong *)(param_2 + 0x18) = -(ulong)(*(char *)((long)plVar21 + 0x3f) == '\x01');
    uVar14 = sqlite3FkRequired(param_1,plVar21,dest_00,iVar12);
    lVar38 = plVar21[2];
    local_180 = (uint)(param_5 == 5);
    if (lVar38 == 0) {
      uVar29 = 0;
    }
    else {
      uVar29 = 0;
      local_180 = (uint)(param_5 == 5);
      do {
        if (lVar38 == lVar37 || (iVar12 != 0 || 1 < uVar14)) {
LAB_010913d4:
          iVar15 = (int)param_1[7] + 1;
          *(uint *)(param_1 + 7) = iVar15 + (uint)*(ushort *)(lVar38 + 0x60);
          if (iVar15 == 0) goto LAB_0109134c;
        }
        else {
          if (*(long *)(lVar38 + 0x48) != 0) {
            local_80 = 0;
            local_a0 = 0;
            uStack_88 = 0;
            uStack_90 = 0;
            pcStack_98 = checkConstraintExprNode;
            puStack_78 = dest_00;
            walkExpr(&local_a0);
            uVar6 = local_80._4_2_ & 0xfffd;
            if (iVar13 != 0) {
              uVar6 = local_80._4_2_;
            }
            if (uVar6 != 0) goto LAB_010913d4;
          }
          if (*(short *)(lVar38 + 0x5e) != 0) {
            uVar43 = 0;
            lVar30 = 8;
            do {
              lVar39 = (long)*(short *)(*(long *)(lVar38 + 8) + uVar43 * 2);
              if (lVar39 < 0) {
                local_80 = 0;
                local_a0 = 0;
                uStack_88 = 0;
                uStack_90 = 0;
                pcStack_98 = checkConstraintExprNode;
                if (*(long *)(*(long *)(lVar38 + 0x50) + lVar30) == 0) {
                  local_80._4_2_ = 0;
                  puStack_78 = dest_00;
                }
                else {
                  puStack_78 = dest_00;
                  walkExpr(&local_a0);
                }
                uVar6 = local_80._4_2_ & 0xfffd;
                if (iVar13 != 0) {
                  uVar6 = local_80._4_2_;
                }
                if (uVar6 != 0) goto LAB_01091480;
              }
              else if (-1 < *(int *)(dest_00 + lVar39 * 4)) {
LAB_01091480:
                iVar15 = (int)param_1[7] + 1;
                *(uint *)(param_1 + 7) = iVar15 + (uint)*(ushort *)(lVar38 + 0x60);
                if ((param_5 == 0xb) && (*(char *)(lVar38 + 0x62) == '\x05')) {
                  local_180 = 1;
                }
                if (iVar15 != 0) goto LAB_01091358;
                break;
              }
              uVar43 = uVar43 + 1;
              lVar30 = lVar30 + 0x18;
            } while (uVar43 < *(ushort *)(lVar38 + 0x5e));
          }
LAB_0109134c:
          iVar15 = 0;
          dest[uVar29 + 1] = 0;
        }
LAB_01091358:
        *(int *)(puVar2 + uVar29 * 4) = iVar15;
        uVar29 = uVar29 + 1;
        lVar38 = *(long *)(lVar38 + 0x28);
      } while (lVar38 != 0);
      uVar29 = uVar29 & 0xffffffff;
    }
    iVar15 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar15;
    *(int *)(puVar2 + uVar29 * 4) = iVar15;
    local_e0 = local_180;
    if (local_180 != 0) {
      fastMemset(dest,1,(ulong)(uVar19 + 1));
    }
    if (*(char *)((long)param_1 + 0x1e) == '\0') {
      *(ushort *)((long)plVar22 + 0xce) = *(ushort *)((long)plVar22 + 0xce) | 0x10;
    }
    sqlite3BeginWriteOperation(param_1,lVar33 != 0 || uVar14 != 0,iVar20);
    cVar41 = *(char *)((long)plVar21 + 0x3f);
    if (cVar41 == '\x01') {
      iVar20 = 0;
      iVar45 = 0;
      local_180 = 0;
      uVar17 = 0;
      local_134 = 0;
    }
    else {
      uVar17 = *(undefined4 *)(puVar2 + uVar29 * 4);
      iVar20 = (int)param_1[7] + 1;
      if (((lVar33 == 0) && (local_164 == 0)) && (uVar14 == 0)) {
        local_134 = 0;
        iVar15 = iVar20;
      }
      else {
        local_134 = (int)param_1[7] + 2;
        iVar15 = iVar20 + *(short *)((long)plVar21 + 0x36);
      }
      iVar45 = iVar20;
      iVar16 = iVar15;
      if ((iVar12 != 0 || lVar33 != 0) || uVar14 != 0) {
        iVar16 = iVar15 + 1;
        iVar45 = iVar15 + 1;
      }
      local_180 = iVar16 + 1;
      *(int *)(param_1 + 7) = iVar16 + *(short *)((long)plVar21 + 0x36);
    }
    if (cVar5 == '\x02') {
      lVar38 = param_1[0x2a];
      param_1[0x2a] = *plVar21;
      plVar46 = param_1;
      if (iVar42 == 0) {
        sqlite3MaterializeView(param_1,plVar21,param_4,uVar27);
        goto LAB_01091678;
      }
      bVar9 = false;
LAB_010916a0:
      if (cVar41 == '\x01') {
        updateVirtualTable(param_1,param_2,plVar21,param_3,local_130,dest_00,param_4,param_5);
      }
      else {
        iVar15 = *(int *)((long)param_1 + 0x44) + -1;
        *(int *)((long)param_1 + 0x44) = iVar15;
        if ((((*(byte *)(lVar40 + 0x34) & 1) == 0) || (param_1[0x15] != 0)) ||
           (*(char *)((long)param_1 + 0x1e) != '\0')) {
          local_1c0 = 0;
        }
        else {
          local_1c0 = 0;
          if ((param_6 == 0) && (*(char *)((long)param_1 + 0xc5) == '\0')) {
            local_1c0 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_1c0;
            sqlite3VdbeAddOp2(plVar22,0x46,0);
          }
        }
        local_13c = uVar27;
        if ((!bVar9) || ((char)plVar21[6] < '\0')) {
          if (lVar37 == 0) {
            sVar25 = 0;
          }
          else {
            sVar25 = *(short *)(lVar37 + 0x5e);
          }
          uVar35 = (uint)sVar25;
          local_1e4 = (int)param_1[7] + 1;
          local_1ac = iVar42 + (int)param_1[7] + uVar35 + 1;
          *(int *)(param_1 + 7) = local_1ac;
          if (param_6 == 0) {
            if (cVar5 == '\x02') {
              iVar16 = (int)*(short *)((long)plVar21 + 0x36);
            }
            else {
              iVar16 = 0;
            }
            local_1a0 = *(uint *)((long)param_1 + 0x34);
            iVar16 = iVar42 + uVar35 + iVar16;
            *(uint *)((long)param_1 + 0x34) = local_1a0 + 1;
            if (lVar37 == 0) {
              local_1fc = sqlite3VdbeAddOp2(plVar22,0x73,local_1a0,iVar16);
            }
            else {
              sqlite3VdbeAddOp3(plVar22,0x49,0);
              local_1fc = sqlite3VdbeAddOp2(plVar22,0x73,local_1a0,iVar16);
              lVar30 = sqlite3KeyInfoOfIndex(param_1,lVar37);
              if (lVar30 != 0) {
                *(short *)(lVar30 + 8) = (short)iVar16;
                sqlite3VdbeAppendP4(plVar22,lVar30,0xfffffff7);
              }
            }
            if (!bVar9) {
              updateFromSelect(param_1,local_1a0,lVar37,param_3,param_2,param_4);
              local_13c = local_1a0;
              if (cVar5 != '\x02') {
                local_13c = uVar27;
              }
            }
            goto LAB_01091904;
          }
          local_1fc = 0;
          local_1a0 = 0;
          if (iVar42 == 0) {
LAB_01091954:
            sqlite3ExprIfFalse(param_1,param_4,iVar15,0x10);
            bVar4 = 0;
            cVar41 = '\x01';
            local_1e0 = 0;
            local_1f8 = extraout_x8;
            local_1f0 = extraout_x8;
            goto LAB_01091984;
          }
LAB_01091914:
          local_1ac = local_1e4;
          local_1b8 = (ulong)uVar35;
          cVar41 = '\0';
          local_1e0 = 0;
          bVar8 = true;
          local_1f8 = param_1;
          if ((long *)param_1[0x14] != (long *)0x0) {
            local_1f8 = (long *)param_1[0x14];
          }
          *(undefined1 *)(local_1f8 + 4) = 1;
          bVar4 = 1;
          local_1f0 = local_1f8;
          local_1e4 = local_1ac;
        }
        else {
          sqlite3VdbeAddOp3(plVar22,0x49,0,uVar17);
          local_1a0 = *(uint *)((long)param_1 + 0x34);
          *(uint *)((long)param_1 + 0x34) = local_1a0 + 1;
          local_1fc = sqlite3VdbeAddOp3(plVar22,0x73,local_1a0,0,uVar17);
          local_1e4 = 0;
          sVar25 = 0;
          local_1ac = 0;
LAB_01091904:
          if (iVar42 != 0) {
            uVar35 = (uint)sVar25;
            local_1e4 = local_1e4;
            goto LAB_01091914;
          }
          if (param_6 != 0) goto LAB_01091954;
          uVar26 = 4;
          if ((((local_e0 == 0 && iVar12 == 0) && uVar14 == 0) &&
              *(char *)((long)param_1 + 0x1e) == '\0') && lVar33 == 0) {
            uVar26 = 0xc;
          }
          local_1e0 = sqlite3WhereBegin(param_1,param_2,param_4,0,0,uVar26,iVar11);
          if (local_1e0 == 0) goto joined_r0x010926f4;
          local_1f8 = *(long **)(local_1e0 + 0x28);
          cVar41 = *(char *)(local_1e0 + 0x42);
          local_1f0 = (long *)((ulong)local_1f8 >> 0x20);
          bVar4 = *(byte *)(local_1e0 + 0x44) & 1;
          if (cVar41 == '\x01') {
            cVar41 = '\x01';
          }
          else {
            plVar3 = param_1;
            if ((long *)param_1[0x14] != (long *)0x0) {
              plVar3 = (long *)param_1[0x14];
            }
            *(undefined1 *)(plVar3 + 4) = 1;
            if (cVar41 == '\x02') {
              if (((long)local_1f8 < 0) ||
                 (uVar27 = (uint)((ulong)local_1f8 >> 0x20), local_13c == uVar27)) {
                cVar41 = '\x02';
              }
              else {
                cVar41 = '\x02';
                if (dest[(int)(uVar27 - uVar18)] != 0) {
                  cVar41 = '\0';
                }
              }
            }
          }
LAB_01091984:
          if ((char)plVar21[6] < '\0') {
            local_1b8 = (ulong)(uint)(int)sVar25;
            if (0 < sVar25) {
              lVar30 = 0;
              iVar42 = local_1e4;
              do {
                sqlite3ExprCodeGetColumnOfTable
                          (plVar22,plVar21,local_13c,
                           (long)*(short *)(*(long *)(lVar37 + 8) + lVar30),iVar42);
                lVar30 = lVar30 + 2;
                iVar42 = iVar42 + 1;
              } while (local_1b8 << 1 != lVar30);
            }
            if (cVar41 == '\0') {
              uVar23 = sqlite3IndexAffinityStr(lVar40,lVar37);
              sqlite3VdbeAddOp4(plVar22,0x5f,local_1e4,local_1b8,local_1ac,uVar23,local_1b8);
              sqlite3VdbeAddOp4Int(plVar22,0x88,local_1a0,local_1ac,local_1e4,local_1b8);
              cVar41 = '\0';
              local_1b8 = 0;
            }
            else {
              if (local_1fc != 0) {
                sqlite3VdbeChangeToNoop(plVar22);
              }
              local_1ac = local_1e4;
            }
            bVar8 = false;
          }
          else {
            sqlite3VdbeAddOp2(plVar22,0x85,local_13c,iVar20);
            if (cVar41 == '\0') {
              iVar42 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar42;
              *(int *)(puVar2 + uVar29 * 4) = iVar42;
              sqlite3VdbeAddOp3(plVar22,0x7e,local_1a0,uVar17,iVar20);
            }
            else if (local_1fc != 0) {
              sqlite3VdbeChangeToNoop(plVar22);
            }
            bVar8 = false;
            local_1b8 = 0;
          }
        }
        iVar42 = iVar15;
        if (param_6 == 0) {
          bVar7 = false;
          if (cVar41 != '\x02') {
            bVar7 = bVar9;
          }
          if (bVar7) {
            sqlite3WhereEnd(local_1e0);
          }
          uVar27 = (uint)local_1f8;
          uVar35 = (uint)local_1f0;
          if (cVar5 == '\x02') {
LAB_01091d80:
            if (cVar41 == '\0') {
              bVar7 = false;
              if (lVar37 == 0) {
                bVar7 = (bool)(bVar8 ^ 1);
              }
              if (bVar7) {
                sqlite3VdbeAddOp2(plVar22,0x26,local_1a0,iVar15);
                iVar42 = *(int *)((long)param_1 + 0x44) + -1;
                *(int *)((long)param_1 + 0x44) = iVar42;
                uVar17 = sqlite3VdbeAddOp2(plVar22,0x85,local_1a0,iVar20);
                sqlite3VdbeAddOp3(plVar22,0x21,local_13c,iVar42,iVar20);
              }
              else {
                iVar42 = *(int *)((long)param_1 + 0x44) + -1;
                *(int *)((long)param_1 + 0x44) = iVar42;
                sqlite3VdbeAddOp2(plVar22,0x26,local_1a0,iVar15);
                uVar17 = (undefined4)plVar22[0x13];
                if (bVar8) {
                  if (cVar5 != '\x02') {
                    if (lVar37 == 0) {
                      sqlite3VdbeAddOp2(plVar22,0x85,local_1a0,iVar20);
                      sqlite3VdbeAddOp3(plVar22,0x21,local_13c,iVar42,iVar20);
                    }
                    else {
                      iVar16 = (int)sVar25;
                      if (0 < iVar16) {
                        iVar44 = 0;
                        do {
                          sqlite3VdbeAddOp3(plVar22,0x5c,local_1a0,iVar44,local_1e4 + iVar44);
                          iVar44 = iVar44 + 1;
                        } while (iVar16 != iVar44);
                      }
                      sqlite3VdbeAddOp4Int(plVar22,0x1e,local_13c,iVar42,local_1e4,iVar16);
                    }
                  }
                }
                else {
                  sqlite3VdbeAddOp2(plVar22,0x84,local_1a0,local_1ac);
                  sqlite3VdbeAddOp4Int(plVar22,0x1e,local_13c,iVar42,local_1ac,0);
                }
              }
              goto joined_r0x01091ed4;
            }
          }
          else {
            if (cVar41 == '\0') {
LAB_01091d5c:
              sqlite3OpenTableAndIndices(param_1,plVar21,0x65,0,uVar18,dest,0,0);
              goto LAB_01091d80;
            }
            if (-1 < (int)uVar27) {
              dest[(int)(uVar27 - uVar18)] = 0;
            }
            if (-1 < (int)uVar35) {
              dest[(int)(uVar35 - uVar18)] = 0;
            }
            if ((cVar41 != '\x02') || ((int)(uVar19 + ((int)~uVar35 >> 0x1f)) < 1))
            goto LAB_01091d5c;
            iVar16 = sqlite3VdbeAddOp0(plVar22,0x11);
            sqlite3OpenTableAndIndices(param_1,plVar21,0x65,0,uVar18,dest,0,0);
            if (iVar16 != 0) {
              iVar44 = (int)plVar22[0x13] + -1;
              if (iVar16 == iVar44) {
                *(int *)(plVar22 + 0x13) = iVar16;
              }
              else {
                if (*(char *)(*plVar22 + 99) == '\0') {
                  if (-1 < iVar16) {
                    iVar44 = iVar16;
                  }
                  puVar32 = (undefined1 *)(plVar22[0x12] + (long)iVar44 * 0x18);
                }
                else {
                  puVar32 = &sqlite3VdbeGetOp_dummy;
                }
                *(int *)(puVar32 + 8) = (int)plVar22[0x13];
              }
            }
          }
          if ((uVar27 != local_13c) && (uVar35 != local_13c)) {
            sqlite3VdbeAddOp4Int(plVar22,0x1e,local_13c,iVar15,local_1ac,local_1b8);
          }
          if (cVar41 != '\x01') {
            iVar42 = *(int *)((long)param_1 + 0x44) + -1;
            *(int *)((long)param_1 + 0x44) = iVar42;
          }
          iVar16 = iVar20;
          if (lVar37 != 0) {
            iVar16 = local_1ac;
          }
          sqlite3VdbeAddOp2(plVar22,0x32,iVar16,iVar15);
          uVar17 = 0;
        }
        else {
          uVar17 = 0;
        }
joined_r0x01091ed4:
        if (iVar13 != 0) {
          if (bVar9) {
            sqlite3ExprCode(param_1,local_130,iVar45);
          }
          else {
            sqlite3VdbeAddOp3(plVar22,0x5c,local_1a0,local_138,iVar45);
          }
          sqlite3VdbeAddOp1(plVar22,0xf,iVar45);
        }
        if (((lVar33 != 0) || (local_164 != 0)) || (uVar14 != 0)) {
          if (uVar14 == 0) {
            uVar18 = 0;
          }
          else {
            uVar18 = sqlite3FkOldmask(param_1,plVar21);
          }
          uVar19 = sqlite3TriggerColmask(param_1,lVar33,param_3,0,3,plVar21,param_5);
          if (0 < *(short *)((long)plVar21 + 0x36)) {
            uVar29 = 0;
            lVar30 = 0xe;
            do {
              uVar6 = *(ushort *)(plVar21[1] + lVar30);
              sVar10 = sqlite3TableColumnToStorage(plVar21,uVar29 & 0xffffffff);
              if ((uVar19 | uVar18) == 0xffffffff) {
LAB_01091f98:
                sqlite3ExprCodeGetColumnOfTable
                          (plVar22,plVar21,local_13c,uVar29 & 0xffffffff,local_134 + sVar10);
              }
              else {
                if (uVar29 < 0x20) {
                  if ((1 << (ulong)((uint)uVar29 & 0x1f) & (uVar19 | uVar18)) != 0 ||
                      (uVar6 & 1) != 0) goto LAB_01091f98;
                }
                else if ((uVar6 & 1) != 0) goto LAB_01091f98;
                sqlite3VdbeAddOp2(plVar22,0x49,0,local_134 + sVar10);
              }
              uVar29 = uVar29 + 1;
              lVar30 = lVar30 + 0x10;
            } while ((long)uVar29 < (long)*(short *)((long)plVar21 + 0x36));
          }
          if ((lVar37 == 0) && (iVar13 == 0)) {
            sqlite3VdbeAddOp2(plVar22,0x4e,iVar20,iVar45);
          }
        }
        uVar19 = sqlite3TriggerColmask(param_1,lVar33,param_3,1,1,plVar21,param_5);
        uVar18 = local_dc;
        lVar30 = (long)*(short *)((long)plVar21 + 0x36);
        if (0 < *(short *)((long)plVar21 + 0x36)) {
          uVar29 = 0;
          lVar39 = 0xe;
          uVar27 = local_180;
          do {
            if (uVar29 == (long)*(short *)((long)plVar21 + 0x34)) {
LAB_010920e0:
              sqlite3VdbeAddOp2(plVar22,0x49,0,uVar27);
            }
            else if ((*(ushort *)(plVar21[1] + lVar39) & 0x60) == 0) {
              uVar35 = *(uint *)(dest_00 + uVar29 * 4);
              if ((int)uVar35 < 0) {
                if ((((uVar18 & 1) != 0) && (uVar29 < 0x20)) &&
                   ((uVar19 >> (ulong)((uint)uVar29 & 0x1f) & 1) == 0)) goto LAB_010920e0;
                sqlite3ExprCodeGetColumnOfTable
                          (plVar22,plVar21,local_13c,uVar29 & 0xffffffff,uVar27);
                bVar4 = 0;
              }
              else if (bVar8) {
                iVar13 = (int)lVar30;
                if (cVar5 != '\x02') {
                  iVar13 = (int)sVar25;
                }
                sqlite3VdbeAddOp3(plVar22,0x5c,local_1a0,uVar35 + iVar13,uVar27);
              }
              else {
                sqlite3ExprCode(param_1,*(undefined8 *)(param_3 + (ulong)uVar35 * 6 + 2),uVar27);
              }
            }
            else {
              uVar27 = uVar27 + ((int)((uint)*(ushort *)(plVar21[1] + lVar39) << 0x1a) >> 0x1f);
            }
            lVar30 = (long)*(short *)((long)plVar21 + 0x36);
            uVar29 = uVar29 + 1;
            uVar27 = uVar27 + 1;
            lVar39 = lVar39 + 0x10;
          } while ((long)uVar29 < lVar30);
        }
        if ((*(byte *)(plVar21 + 6) & 0x60) != 0) {
          sqlite3ComputeGeneratedColumns(param_1,local_180,plVar21);
        }
        if (((byte)local_dc & 1) == 0) {
LAB_010922f0:
          if (cVar5 != '\x02') {
            sqlite3GenerateConstraintChecks
                      (param_1,plVar21,puVar2,local_13c,iVar11,iVar45,iVar20,iVar12,param_5 & 0xff,
                       iVar42,&local_e0,dest_00,0);
            if ((local_e0 != 0) || (iVar12 != 0)) {
              if (lVar37 == 0) {
                sqlite3VdbeAddOp3(plVar22,0x21,local_13c,iVar42,iVar20);
              }
              else {
                sqlite3VdbeAddOp4Int(plVar22,0x1e,local_13c,iVar42,local_1ac,local_1b8);
              }
            }
            if (uVar14 != 0) {
              sqlite3FkCheck(param_1,plVar21,iVar20,0,dest_00,iVar12);
            }
            sqlite3GenerateRowIndexDelete(param_1,plVar21,local_13c,iVar11,puVar2,0xffffffff);
            if (bVar4 != 0) {
              sqlite3VdbeAddOp1(plVar22,0x8d,local_13c);
            }
            if ((1 < uVar14) || (iVar12 != 0)) {
              sqlite3VdbeAddOp2(plVar22,0x80,local_13c,0);
            }
            if (uVar14 == 0) {
              uVar26 = 6;
              if (cVar41 != '\x02') {
                uVar26 = 4;
              }
              sqlite3CompleteInsertion(param_1,plVar21,local_13c,iVar11,iVar45,puVar2,uVar26,0,0);
            }
            else {
              sqlite3FkCheck(param_1,plVar21,0,iVar45,dest_00,iVar12);
              uVar26 = 6;
              if (cVar41 != '\x02') {
                uVar26 = 4;
              }
              sqlite3CompleteInsertion(param_1,plVar21,local_13c,iVar11,iVar45,puVar2,uVar26,0,0);
              sqlite3FkActions(param_1,plVar21,param_3,iVar20,dest_00,iVar12);
            }
          }
        }
        else {
          sqlite3TableAffinity(plVar22,plVar21,local_180);
          sqlite3CodeRowTrigger(param_1,lVar33,0x80,param_3,1,plVar21,iVar20,param_5,iVar42);
          if (cVar5 != '\x02') {
            if (lVar37 == 0) {
              sqlite3VdbeAddOp3(plVar22,0x21,local_13c,iVar42,iVar20);
            }
            else {
              sqlite3VdbeAddOp4Int(plVar22,0x1e,local_13c,iVar42,local_1ac,local_1b8);
            }
            sVar25 = *(short *)((long)plVar21 + 0x36);
            if (0 < sVar25) {
              uVar29 = 0;
              lVar30 = 0xe;
              uVar18 = local_180;
              do {
                if ((*(ushort *)(plVar21[1] + lVar30) & 0x60) == 0) {
                  if ((*(int *)(dest_00 + uVar29 * 4) < 0) &&
                     (uVar29 != (long)*(short *)((long)plVar21 + 0x34))) {
                    sqlite3ExprCodeGetColumnOfTable
                              (plVar22,plVar21,local_13c,uVar29 & 0xffffffff,uVar18);
                    sVar25 = *(short *)((long)plVar21 + 0x36);
                  }
                }
                else {
                  uVar18 = uVar18 + ((int)((uint)*(ushort *)(plVar21[1] + lVar30) << 0x1a) >> 0x1f);
                }
                uVar29 = uVar29 + 1;
                uVar18 = uVar18 + 1;
                lVar30 = lVar30 + 0x10;
              } while ((long)uVar29 < (long)sVar25);
            }
            if ((*(byte *)(plVar21 + 6) & 0x60) != 0) {
              sqlite3ComputeGeneratedColumns(param_1,local_180,plVar21);
            }
            goto LAB_010922f0;
          }
        }
        if (local_1c0 != 0) {
          sqlite3VdbeAddOp2(plVar22,0x54,local_1c0,1);
        }
        sqlite3CodeRowTrigger(param_1,lVar33,0x80,param_3,2,plVar21,iVar20,param_5,iVar42);
        if (cVar41 != '\x01') {
          if (cVar41 == '\x02') {
            sqlite3VdbeResolveLabel(plVar22,iVar42);
            sqlite3WhereEnd(local_1e0);
          }
          else {
            sqlite3VdbeResolveLabel(plVar22,iVar42);
            sqlite3VdbeAddOp2(plVar22,5,local_1a0,uVar17);
          }
        }
        sqlite3VdbeResolveLabel(plVar22,iVar15);
        if (((*(char *)((long)param_1 + 0x1e) == '\0') && (param_6 == 0 && param_1[0x15] == 0)) &&
           (param_1[0x13] != 0)) {
          autoIncrementEnd(param_1);
        }
        if (local_1c0 != 0) {
          sqlite3VdbeAddOp2(plVar22,0x51,local_1c0,1);
          sqlite3VdbeSetNumCols(plVar22,1);
          if (*(char *)(*plVar22 + 99) == '\0') {
            sqlite3VdbeMemSetStr(plVar22[0x14],"rows updated",0xffffffffffffffff,1,0);
          }
        }
      }
    }
    else {
      lVar38 = 0;
      if (iVar42 != 0) {
        bVar9 = false;
        plVar46 = (long *)0x0;
        goto LAB_010916a0;
      }
      plVar46 = (long *)0x0;
LAB_01091678:
      iVar15 = sqlite3ResolveExprNames(&local_d8,param_4);
      if (iVar15 == 0) {
        cVar41 = *(char *)((long)plVar21 + 0x3f);
        bVar9 = true;
        goto LAB_010916a0;
      }
    }
joined_r0x010926f4:
    if (plVar46 != (long *)0x0) {
      plVar46[0x2a] = lVar38;
    }
  }
LAB_010925f0:
  if (lVar40 != 0) {
LAB_010925f4:
    if (*(long *)(lVar40 + 0x2f8) != 0) {
      measureAllocationSize(lVar40,dest_00);
      goto LAB_01090c10;
    }
    if (dest_00 < *(____u8 *)(lVar40 + 0x1e8)) {
      if (*(____u8 *)(lVar40 + 0x1d8) <= dest_00) {
        *(undefined8 *)dest_00 = *(undefined8 *)(lVar40 + 0x1d0);
        *(____u8 *)(lVar40 + 0x1d0) = dest_00;
        goto LAB_01090c10;
      }
      if (*(____u8 *)(lVar40 + 0x1e0) <= dest_00) {
        *(undefined8 *)dest_00 = *(undefined8 *)(lVar40 + 0x1c0);
        *(____u8 *)(lVar40 + 0x1c0) = dest_00;
        goto LAB_01090c10;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar20 = (*DAT_01118580)(dest_00,param_2);
    sqlite3Stat = sqlite3Stat - iVar20;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(dest_00);
LAB_01090c10:
  sqlite3SrcListDelete(lVar40,param_2);
  if (param_3 != (int *)0x0) {
    exprListDeleteNN(lVar40,param_3);
  }
  if (param_4 != 0) {
    sqlite3ExprDeleteNN(lVar40,param_4);
  }
  return;
LAB_01090d58:
  puVar28 = (undefined8 *)puVar28[5];
  if (puVar28 == (undefined8 *)0x0) goto LAB_01090d60;
  goto LAB_01090d1c;
}

