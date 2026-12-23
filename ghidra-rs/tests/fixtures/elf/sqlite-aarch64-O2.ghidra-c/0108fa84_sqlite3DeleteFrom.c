
void sqlite3DeleteFrom(long *param_1,long param_2,long param_3)

{
  uint uVar1;
  int iVar2;
  byte bVar3;
  char cVar4;
  char cVar5;
  short sVar6;
  uint uVar7;
  bool bVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  long *plVar13;
  long *plVar14;
  undefined4 uVar15;
  undefined8 *puVar16;
  undefined8 uVar17;
  uint *puVar18;
  undefined1 *puVar19;
  long lVar20;
  uint *puVar21;
  uint uVar22;
  byte *pbVar23;
  long lVar24;
  long lVar25;
  byte *pbVar26;
  byte *pbVar27;
  long lVar28;
  long *plVar29;
  ____u8 dest;
  ulong uVar30;
  long lVar31;
  int local_100;
  int local_fc;
  int local_f0;
  int local_e4;
  int local_e0;
  long local_c8;
  long *local_c0;
  long local_b8;
  long *local_a8;
  long lStack_a0;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 local_88;
  ulong uStack_80;
  undefined8 local_78;
  undefined8 local_70;
  
  lVar28 = *param_1;
  local_70 = 0;
  if (((int)param_1[6] == 0) && (*(char *)(lVar28 + 99) == '\0')) {
    if (*(long *)(param_2 + 8) == 0) {
      puVar16 = (undefined8 *)(param_2 + 0x10);
    }
    else {
      lVar20 = -0x100000000;
      plVar13 = (long *)(*(long *)(lVar28 + 0x20) + 0x18);
      do {
        lVar25 = *plVar13;
        lVar20 = lVar20 + 0x100000000;
        plVar13 = plVar13 + 4;
      } while (lVar25 != *(long *)(param_2 + 8));
      puVar16 = (undefined8 *)(*(long *)(lVar28 + 0x20) + (lVar20 >> 0x1b));
    }
    plVar13 = (long *)sqlite3LocateTable(param_1,0,*(undefined8 *)(param_2 + 0x18),*puVar16);
    lVar20 = *(long *)(param_2 + 0x28);
    if ((lVar20 != 0) &&
       (((lVar25 = *param_1, lVar25 != 0 && (*(long *)(lVar25 + 0x2f8) != 0)) ||
        (iVar9 = *(int *)(lVar20 + 0x2c) + -1, *(int *)(lVar20 + 0x2c) = iVar9, iVar9 == 0)))) {
      deleteTable(lVar25,lVar20);
    }
    *(long **)(param_2 + 0x28) = plVar13;
    if (plVar13 != (long *)0x0) {
      *(int *)((long)plVar13 + 0x2c) = *(int *)((long)plVar13 + 0x2c) + 1;
      if ((*(ushort *)(param_2 + 0x45) >> 1 & 1) != 0) {
        puVar16 = (undefined8 *)plVar13[2];
        if (puVar16 != (undefined8 *)0x0) {
LAB_0108fc4c:
          pbVar23 = (byte *)*puVar16;
          pbVar26 = *(byte **)(param_2 + 0x68);
          do {
            bVar3 = *pbVar23;
            if (bVar3 == *pbVar26) {
              if (bVar3 == 0) {
                *(undefined8 **)(param_2 + 0x70) = puVar16;
                goto LAB_0108fcd0;
              }
            }
            else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar26]) goto LAB_0108fc88;
            pbVar23 = pbVar23 + 1;
            pbVar26 = pbVar26 + 1;
          } while( true );
        }
LAB_0108fc90:
        sqlite3ErrorMsg(param_1,"no such index: %s",*(byte **)(param_2 + 0x68),0);
        dest = (____u8)0x0;
        *(undefined1 *)((long)param_1 + 0x1d) = 1;
        goto LAB_0108fac4;
      }
LAB_0108fcd0:
      lVar20 = sqlite3TriggersExist(param_1,plVar13,0x7f,0,0);
      cVar4 = *(char *)((long)plVar13 + 0x3f);
      if (lVar20 == 0) {
        if (((*(byte *)(*param_1 + 0x31) >> 6 & 1) != 0) && (cVar4 == '\0')) {
          lVar25 = plVar13[0xc];
          pbVar23 = (byte *)*plVar13;
          puVar18 = (uint *)(lVar25 + 0x50);
          if (*(long *)(lVar25 + 0x60) == 0) {
            puVar21 = (uint *)(lVar25 + 0x54);
          }
          else {
            bVar3 = *pbVar23;
            if (bVar3 == 0) {
              uVar22 = 0;
            }
            else {
              uVar22 = 0;
              pbVar26 = pbVar23;
              do {
                pbVar26 = pbVar26 + 1;
                uVar30 = (ulong)bVar3;
                bVar3 = *pbVar26;
                uVar22 = (uVar22 + (byte)sqlite3UpperToLower[uVar30]) * -0x61c8864f;
              } while (bVar3 != 0);
            }
            uVar1 = *puVar18;
            uVar7 = 0;
            if (uVar1 != 0) {
              uVar7 = uVar22 / uVar1;
            }
            puVar18 = (uint *)(*(long *)(lVar25 + 0x60) + (ulong)(uVar22 - uVar7 * uVar1) * 0x10);
            puVar21 = puVar18;
          }
          uVar22 = *puVar21;
          if (uVar22 != 0) {
            puVar19 = (undefined1 *)(puVar18 + 2);
LAB_0108fdac:
            puVar19 = *(undefined1 **)puVar19;
            uVar22 = uVar22 - 1;
            pbVar26 = *(byte **)((long)puVar19 + 0x18);
            pbVar27 = pbVar23;
            do {
              bVar3 = *pbVar26;
              if (bVar3 == *pbVar27) {
                if (bVar3 == 0) goto LAB_0108fe04;
              }
              else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar27])
              goto LAB_0108fdf0;
              pbVar26 = pbVar26 + 1;
              pbVar27 = pbVar27 + 1;
            } while( true );
          }
          puVar19 = findElementWithHash_nullElement;
          goto LAB_0108fe04;
        }
        goto LAB_0108fe1c;
      }
      iVar9 = 1;
      goto LAB_0108fe20;
    }
  }
  dest = (____u8)0x0;
  goto LAB_0108fac4;
LAB_0108fc88:
  puVar16 = (undefined8 *)puVar16[5];
  if (puVar16 == (undefined8 *)0x0) goto LAB_0108fc90;
  goto LAB_0108fc4c;
LAB_0108fdf0:
  if (uVar22 == 0) goto code_r0x0108fdf4;
  goto LAB_0108fdac;
code_r0x0108fdf4:
  puVar19 = findElementWithHash_nullElement;
LAB_0108fe04:
  if ((*(long *)((long)puVar19 + 0x10) == 0) && (plVar13[9] == 0)) {
LAB_0108fe1c:
    iVar9 = 0;
  }
  else {
    iVar9 = 1;
  }
LAB_0108fe20:
  iVar10 = sqlite3ViewGetColumnNames(param_1,plVar13);
  if ((iVar10 == 0) && (iVar10 = sqlite3IsReadOnly(param_1,plVar13,lVar20 != 0), iVar10 == 0)) {
    if (plVar13[0xc] == 0) {
      uVar30 = 0xffff8000;
    }
    else {
      uVar30 = 0xffffffff;
      plVar14 = (long *)(*(long *)(lVar28 + 0x20) + 0x18);
      do {
        lVar25 = *plVar14;
        uVar30 = (ulong)((int)uVar30 + 1);
        plVar14 = plVar14 + 4;
      } while (lVar25 != plVar13[0xc]);
    }
    iVar10 = sqlite3AuthCheck(param_1,9,*plVar13,0,
                              *(undefined8 *)
                               (*(long *)(lVar28 + 0x20) +
                               (-(uVar30 >> 0x1f) & 0xffffffe000000000 | uVar30 << 5)));
    if (iVar10 != 1) {
      iVar2 = *(int *)((long)param_1 + 0x34);
      lVar25 = plVar13[2];
      uVar22 = 0;
      iVar11 = iVar2 + 1;
      *(int *)((long)param_1 + 0x34) = iVar11;
      *(int *)(param_2 + 0x48) = iVar2;
      if (lVar25 != 0) {
        do {
          lVar25 = *(long *)(lVar25 + 0x28);
          iVar11 = iVar11 + 1;
          uVar22 = uVar22 + 1;
        } while (lVar25 != 0);
        *(int *)((long)param_1 + 0x34) = iVar11;
      }
      if (cVar4 == '\x02') {
        local_b8 = param_1[0x2a];
        param_1[0x2a] = *plVar13;
        local_c0 = param_1;
      }
      else {
        local_c0 = (long *)0x0;
        local_b8 = 0;
      }
      plVar14 = (long *)sqlite3GetVdbe();
      if (plVar14 == (long *)0x0) {
LAB_0108ff84:
        dest = (____u8)0x0;
      }
      else {
        if (*(char *)((long)param_1 + 0x1e) == '\0') {
          *(ushort *)((long)plVar14 + 0xce) = *(ushort *)((long)plVar14 + 0xce) | 0x10;
        }
        sqlite3BeginWriteOperation(param_1,iVar9,uVar30);
        if (cVar4 == '\x02') {
          sqlite3MaterializeView(param_1,plVar13,param_3,iVar2);
          local_70 = CONCAT44(iVar2,iVar2);
        }
        local_78 = 0;
        uStack_80 = 0;
        local_88 = 0;
        uStack_90 = 0;
        local_98 = 0;
        local_a8 = param_1;
        lStack_a0 = param_2;
        iVar11 = sqlite3ResolveExprNames(&local_a8,param_3);
        if (iVar11 != 0) goto LAB_0108ff84;
        if ((*(byte *)(lVar28 + 0x34) & 1) == 0) {
          local_e0 = 0;
        }
        else if (((*(char *)((long)param_1 + 0x1e) == '\0') && (param_1[0x15] == 0)) &&
                (*(char *)((long)param_1 + 0xc5) == '\0')) {
          local_e0 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = local_e0;
          sqlite3VdbeAddOp2(plVar14,0x46,0);
        }
        else {
          local_e0 = 0;
        }
        if (((iVar9 == 0) && (param_3 == 0)) &&
           ((iVar10 == 0 && (*(char *)((long)plVar13 + 0x3f) != '\x01')))) {
          sqlite3TableLock(param_1,uVar30,(int)plVar13[5],1,*plVar13);
          if (-1 < (char)plVar13[6]) {
            iVar9 = local_e0;
            if (local_e0 == 0) {
              iVar9 = -1;
            }
            sqlite3VdbeAddOp4(plVar14,0x8f,(int)plVar13[5],uVar30,iVar9,*plVar13,0xffffffff);
          }
          lVar20 = plVar13[2];
          if (lVar20 == 0) {
            dest = (____u8)0x0;
          }
          else {
            iVar9 = local_e0;
            if (local_e0 == 0) {
              iVar9 = -1;
            }
            do {
              sqlite3VdbeAddOp2(plVar14,0x8f,*(undefined4 *)(lVar20 + 0x58),uVar30);
              if (((*(ushort *)(lVar20 + 99) & 3) == 2) && ((char)plVar13[6] < '\0')) {
                puVar19 = &sqlite3VdbeGetOp_dummy;
                if (*(char *)(*plVar14 + 99) == '\0') {
                  puVar19 = (undefined1 *)(plVar14[0x12] + (long)(int)plVar14[0x13] * 0x18 + -0x18);
                }
                *(int *)(puVar19 + 0xc) = iVar9;
              }
              lVar20 = *(long *)(lVar20 + 0x28);
            } while (lVar20 != 0);
            dest = (____u8)0x0;
          }
LAB_01090818:
          if (((*(char *)((long)param_1 + 0x1e) == '\0') && (param_1[0x15] == 0)) &&
             (param_1[0x13] != 0)) {
            autoIncrementEnd(param_1,param_2);
          }
          if (local_e0 != 0) {
            sqlite3VdbeAddOp2(plVar14,0x51,local_e0,1);
            sqlite3VdbeSetNumCols(plVar14,1);
            if (*(char *)(*plVar14 + 99) == '\0') {
              sqlite3VdbeMemSetStr(plVar14[0x14],"rows deleted",0xffffffffffffffff,1,0);
            }
          }
        }
        else {
          uVar15 = 0x14;
          if (iVar9 == 0 && (uStack_80 & 0x40) == 0) {
            uVar15 = 0x1c;
          }
          if ((char)plVar13[6] < '\0') {
            for (local_c8 = plVar13[2]; (local_c8 != 0 && ((*(ushort *)(local_c8 + 99) & 3) != 2));
                local_c8 = *(long *)(local_c8 + 0x28)) {
            }
            local_f0 = *(int *)((long)param_1 + 0x34);
            sVar6 = *(short *)(local_c8 + 0x5e);
            local_e4 = (int)param_1[7] + 1;
            *(int *)((long)param_1 + 0x34) = local_f0 + 1;
            *(int *)(param_1 + 7) = (int)param_1[7] + (int)sVar6;
            local_fc = sqlite3VdbeAddOp2(plVar14,0x73);
            sqlite3VdbeSetP4KeyInfo(param_1,local_c8);
            local_100 = 0;
          }
          else {
            local_100 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_100;
            sqlite3VdbeAddOp2(plVar14,0x49,0);
            local_c8 = 0;
            local_f0 = 0;
            local_fc = 0;
            sVar6 = 1;
            local_e4 = 0;
          }
          lVar25 = sqlite3WhereBegin(param_1,param_2,param_3,0,0,uVar15,iVar2 + 1);
          if (lVar25 == 0) {
            dest = (____u8)0x0;
          }
          else {
            cVar5 = *(char *)(lVar25 + 0x42);
            lVar24 = *(long *)(lVar25 + 0x28);
            if (cVar5 != '\x01') {
              plVar29 = param_1;
              if ((long *)param_1[0x14] != (long *)0x0) {
                plVar29 = (long *)param_1[0x14];
              }
              *(undefined1 *)(plVar29 + 4) = 1;
            }
            if ((*(byte *)(lVar25 + 0x44) & 1) != 0) {
              sqlite3VdbeAddOp1(plVar14,0x8d,iVar2);
            }
            if (local_e0 != 0) {
              sqlite3VdbeAddOp2(plVar14,0x54,local_e0,1);
            }
            iVar9 = (int)((ulong)lVar24 >> 0x20);
            if (local_c8 != 0) {
              uVar30 = (ulong)(uint)(int)sVar6;
              if (0 < sVar6) {
                lVar31 = 0;
                iVar10 = local_e4;
                do {
                  sqlite3ExprCodeGetColumnOfTable
                            (plVar14,plVar13,iVar2,
                             (long)*(short *)(*(long *)(local_c8 + 8) + lVar31),iVar10);
                  lVar31 = lVar31 + 2;
                  iVar10 = iVar10 + 1;
                } while (uVar30 << 1 != lVar31);
              }
              if (cVar5 != '\0') goto LAB_010902e4;
              iVar10 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar10;
              uVar17 = sqlite3IndexAffinityStr(*param_1);
              sqlite3VdbeAddOp4(plVar14,0x5f,local_e4,uVar30,iVar10,uVar17,uVar30);
              sqlite3VdbeAddOp4Int(plVar14,0x88,local_f0,iVar10,local_e4,uVar30);
              sVar6 = 0;
              local_e4 = iVar10;
LAB_01090490:
              sqlite3WhereEnd(lVar25);
              if (cVar4 != '\x02') {
                sqlite3OpenTableAndIndices
                          (param_1,plVar13,0x65,8,iVar2,0,(long)&local_70 + 4,&local_70);
              }
              if (local_c8 == 0) {
                iVar10 = sqlite3VdbeAddOp3(plVar14,0x2d,local_100,0,local_e4);
              }
              else {
                iVar10 = sqlite3VdbeAddOp1(plVar14,0x26,local_f0);
                if (*(char *)((long)plVar13 + 0x3f) == '\x01') {
                  sqlite3VdbeAddOp3(plVar14,0x5c,local_f0,0,local_e4);
                }
                else {
                  sqlite3VdbeAddOp2(plVar14,0x84,local_f0,local_e4);
                }
              }
              dest = (____u8)0x0;
              bVar8 = true;
              iVar11 = 0;
LAB_01090634:
              if (*(char *)((long)plVar13 + 0x3f) == '\x01') {
LAB_01090644:
                for (plVar29 = (long *)plVar13[10]; (plVar29 != (long *)0x0 && (*plVar29 != lVar28))
                    ; plVar29 = (long *)plVar29[5]) {
                }
                sqlite3VtabMakeWritable(param_1,plVar13);
                plVar13 = param_1;
                if ((long *)param_1[0x14] != (long *)0x0) {
                  plVar13 = (long *)param_1[0x14];
                }
                *(undefined1 *)((long)plVar13 + 0x21) = 1;
                if ((cVar5 == '\x01') && (sqlite3VdbeAddOp1(plVar14,0x78,iVar2), param_1[0x14] == 0)
                   ) {
                  *(undefined1 *)(param_1 + 4) = 0;
                }
                sqlite3VdbeAddOp4(plVar14,10,0,1,local_e4,plVar29,0xfffffff4);
                if (0 < (int)*(uint *)(plVar14 + 0x13)) {
                  *(undefined2 *)(plVar14[0x12] + (ulong)*(uint *)(plVar14 + 0x13) * 0x18 + -0x16) =
                       2;
                }
              }
              else {
                sqlite3GenerateRowDelete
                          (param_1,plVar13,lVar20,local_70._4_4_,local_70 & 0xffffffff,local_e4,
                           sVar6,*(char *)((long)param_1 + 0x1e) == '\0',0xb,cVar5,iVar9);
              }
              if (bVar8) {
                if (local_c8 == 0) {
                  sqlite3VdbeGoto(plVar14,iVar10);
                  iVar9 = (int)plVar14[0x13];
                  if (*(char *)(*plVar14 + 99) == '\0') {
                    iVar11 = iVar9 + -1;
                    if (-1 < iVar10) {
                      iVar11 = iVar10;
                    }
                    puVar19 = (undefined1 *)(plVar14[0x12] + (long)iVar11 * 0x18);
                  }
                  else {
                    puVar19 = &sqlite3VdbeGetOp_dummy;
                  }
                }
                else {
                  sqlite3VdbeAddOp2(plVar14,5,local_f0,iVar10 + 1);
                  iVar9 = (int)plVar14[0x13];
                  if (*(char *)(*plVar14 + 99) == '\0') {
                    iVar11 = iVar9 + -1;
                    if (-1 < iVar10) {
                      iVar11 = iVar10;
                    }
                    puVar19 = (undefined1 *)(plVar14[0x12] + (long)iVar11 * 0x18);
                  }
                  else {
                    puVar19 = &sqlite3VdbeGetOp_dummy;
                  }
                }
                *(int *)(puVar19 + 8) = iVar9;
              }
              else {
                sqlite3VdbeResolveLabel(plVar14,iVar11);
                sqlite3WhereEnd(lVar25);
              }
              goto LAB_01090818;
            }
            local_e4 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_e4;
            sqlite3ExprCodeGetColumnOfTable(plVar14,plVar13,iVar2,0xffffffff);
            if (cVar5 == '\0') {
              sqlite3VdbeAddOp2(plVar14,0x9a,local_100,local_e4);
              sVar6 = 1;
              goto LAB_01090490;
            }
LAB_010902e4:
            dest = (____u8)sqlite3DbMallocRawNN(lVar28,uVar22 + 2);
            if (dest != (____u8)0x0) {
              fastMemset(dest,1,(ulong)uVar22 + 1);
              dest[(ulong)uVar22 + 1] = 0;
              if (-1 < (int)lVar24) {
                dest[(int)lVar24 - iVar2] = 0;
              }
              if (-1 < lVar24) {
                dest[iVar9 - iVar2] = 0;
              }
              if (local_fc != 0) {
                sqlite3VdbeChangeToNoop(plVar14);
              }
              iVar11 = *(int *)((long)param_1 + 0x44) + -1;
              *(int *)((long)param_1 + 0x44) = iVar11;
              if (cVar4 != '\x02') {
                if (cVar5 == '\x02') {
                  iVar12 = sqlite3VdbeAddOp0(plVar14,0x11);
                  sqlite3OpenTableAndIndices
                            (param_1,plVar13,0x65,8,iVar2,dest,(long)&local_70 + 4,&local_70);
                  iVar10 = (int)plVar14[0x13] + -1;
                  if (iVar12 == iVar10) {
                    *(int *)(plVar14 + 0x13) = iVar12;
                  }
                  else {
                    if (*(char *)(*plVar14 + 99) == '\0') {
                      if (-1 < iVar12) {
                        iVar10 = iVar12;
                      }
                      puVar19 = (undefined1 *)(plVar14[0x12] + (long)iVar10 * 0x18);
                    }
                    else {
                      puVar19 = &sqlite3VdbeGetOp_dummy;
                    }
                    *(int *)(puVar19 + 8) = (int)plVar14[0x13];
                  }
                }
                else {
                  sqlite3OpenTableAndIndices
                            (param_1,plVar13,0x65,8,iVar2,dest,(long)&local_70 + 4,&local_70);
                }
              }
              if (*(char *)((long)plVar13 + 0x3f) != '\x01') {
                if (dest[local_70._4_4_ - iVar2] != 0) {
                  sqlite3VdbeAddOp4Int(plVar14,0x1e,local_70._4_4_,iVar11,local_e4,(int)sVar6);
                }
                bVar8 = false;
                iVar10 = 0;
                goto LAB_01090634;
              }
              iVar10 = 0;
              bVar8 = false;
              goto LAB_01090644;
            }
            sqlite3WhereEnd(lVar25);
          }
        }
      }
      if (local_c0 != (long *)0x0) {
        local_c0[0x2a] = local_b8;
      }
      goto LAB_0108fac4;
    }
  }
  dest = (____u8)0x0;
LAB_0108fac4:
  sqlite3SrcListDelete(lVar28,param_2);
  if (param_3 != 0) {
    sqlite3ExprDeleteNN(lVar28,param_3);
  }
  if (dest == (____u8)0x0) {
    return;
  }
  if (lVar28 != 0) {
    if (*(long *)(lVar28 + 0x2f8) != 0) {
      measureAllocationSize(lVar28,dest);
      return;
    }
    if (dest < *(____u8 *)(lVar28 + 0x1e8)) {
      if (*(____u8 *)(lVar28 + 0x1d8) <= dest) {
        uVar17 = *(undefined8 *)(lVar28 + 0x1d0);
        *(____u8 *)(lVar28 + 0x1d0) = dest;
        *(undefined8 *)dest = uVar17;
        return;
      }
      if (*(____u8 *)(lVar28 + 0x1e0) <= dest) {
        uVar17 = *(undefined8 *)(lVar28 + 0x1c0);
        *(____u8 *)(lVar28 + 0x1c0) = dest;
        *(undefined8 *)dest = uVar17;
        return;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar9 = (*DAT_01118580)(dest);
    sqlite3Stat = sqlite3Stat - iVar9;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(dest);
  return;
}

