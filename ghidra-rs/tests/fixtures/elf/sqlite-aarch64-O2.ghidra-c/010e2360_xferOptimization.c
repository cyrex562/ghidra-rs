
undefined8
xferOptimization(long *param_1,undefined8 *param_2,long param_3,uint param_4,undefined4 param_5)

{
  int iVar1;
  int iVar2;
  byte bVar3;
  ushort uVar4;
  bool bVar5;
  int iVar6;
  undefined4 uVar7;
  int iVar8;
  undefined4 uVar9;
  undefined8 *puVar10;
  long *plVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  int *piVar14;
  ulong uVar15;
  undefined1 *puVar16;
  byte *pbVar17;
  char *pcVar18;
  byte *pbVar19;
  long lVar20;
  undefined2 uVar21;
  int iVar22;
  long lVar23;
  long lVar24;
  long lVar25;
  long lVar26;
  int local_78;
  int local_74;
  int local_70;
  
  if (((param_3 == 0) || (param_1[0x2f] != 0)) || (*(long *)(param_3 + 0x68) != 0)) {
    return 0;
  }
  lVar24 = *param_1;
  if (*(char *)((long)param_1 + 199) == '\0') {
    lVar20 = param_2[0xb];
    lVar23 = *(long *)(*(long *)(lVar24 + 0x20) + 0x38);
    plVar11 = *(long **)(lVar23 + 0x40);
    if (plVar11 != (long *)0x0) {
      lVar25 = param_2[0xc];
LAB_010e2514:
      lVar26 = plVar11[2];
      if ((*(long *)(lVar26 + 0x30) == lVar25) &&
         (pbVar17 = *(byte **)(lVar26 + 8), pbVar17 != (byte *)0x0)) {
        pbVar19 = (byte *)*param_2;
        do {
          bVar3 = *pbVar17;
          if (bVar3 == *pbVar19) {
            if (bVar3 == 0) goto code_r0x010e2584;
          }
          else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar19]) break;
          pbVar17 = pbVar17 + 1;
          pbVar19 = pbVar19 + 1;
        } while( true );
      }
      goto LAB_010e2524;
    }
LAB_010e2598:
    if (lVar20 != 0) {
      return 0;
    }
  }
  if (*(char *)((long)param_2 + 0x3f) != '\x01') {
    if ((param_4 == 0xb) &&
       ((*(short *)((long)param_2 + 0x34) < 0 ||
        (param_4 = (uint)*(byte *)((long)param_2 + 0x3e), *(byte *)((long)param_2 + 0x3e) == 0xb))))
    {
      param_4 = 2;
    }
    piVar14 = *(int **)(param_3 + 0x28);
    if (((((*piVar14 == 1) && (*(long *)(piVar14 + 0xc) == 0)) && (*(long *)(param_3 + 0x30) == 0))
        && ((*(long *)(param_3 + 0x48) == 0 && (*(long *)(param_3 + 0x38) == 0)))) &&
       ((((*(long *)(param_3 + 0x60) == 0 &&
          ((*(long *)(param_3 + 0x50) == 0 && ((*(byte *)(param_3 + 4) & 1) == 0)))) &&
         (**(int **)(param_3 + 0x20) == 1)) && (**(char **)(*(int **)(param_3 + 0x20) + 2) == -0x4d)
        ))) {
      puVar10 = (undefined8 *)sqlite3LocateTableItem(param_1,0,piVar14 + 2);
      if (puVar10 == (undefined8 *)0x0) {
        return 0;
      }
      if ((*(int *)(puVar10 + 5) != *(int *)(param_2 + 5)) || (puVar10[0xc] != param_2[0xc])) {
        if (((((*(uint *)(puVar10 + 6) ^ *(uint *)(param_2 + 6)) >> 7 & 1) == 0) &&
            (((*(char *)((long)puVar10 + 0x3f) == '\0' &&
              (*(short *)((long)param_2 + 0x36) == *(short *)((long)puVar10 + 0x36))) &&
             (*(short *)((long)param_2 + 0x34) == *(short *)((long)puVar10 + 0x34))))) &&
           (((*(uint *)(param_2 + 6) >> 0x10 & 1) == 0 ||
            ((*(uint *)(puVar10 + 6) >> 0x10 & 1) != 0)))) {
          if (0 < *(short *)((long)param_2 + 0x36)) {
            lVar20 = 0;
            lVar23 = 8;
            do {
              lVar25 = param_2[1];
              lVar26 = puVar10[1];
              uVar4 = *(ushort *)(lVar25 + lVar23 + 6);
              if ((uVar4 & 0x60) != (*(ushort *)(lVar26 + lVar23 + 6) & 0x60)) {
                return 0;
              }
              if ((uVar4 & 0x60) != 0) {
                uVar4 = *(ushort *)(lVar26 + lVar23 + 4);
                if (((uVar4 == 0) || (*(char *)((long)puVar10 + 0x3f) != '\0')) ||
                   ((piVar14 = (int *)puVar10[10], piVar14 == (int *)0x0 ||
                    (*piVar14 < (int)(uint)uVar4)))) {
                  uVar12 = 0;
                }
                else {
                  uVar12 = *(undefined8 *)(piVar14 + (ulong)uVar4 * 6 + -4);
                }
                uVar4 = *(ushort *)(lVar25 + lVar23 + 4);
                if ((((uVar4 == 0) || (*(char *)((long)param_2 + 0x3f) != '\0')) ||
                    (piVar14 = (int *)param_2[10], piVar14 == (int *)0x0)) ||
                   (*piVar14 < (int)(uint)uVar4)) {
                  uVar13 = 0;
                }
                else {
                  uVar13 = *(undefined8 *)(piVar14 + (ulong)uVar4 * 6 + -4);
                }
                iVar6 = sqlite3ExprCompare(0,uVar12,uVar13,0xffffffff);
                if (iVar6 != 0) {
                  return 0;
                }
              }
              if (*(char *)(lVar25 + lVar23 + 1) != *(char *)(lVar26 + lVar23 + 1)) {
                return 0;
              }
              uVar12 = sqlite3ColumnColl(lVar25 + lVar23 + -8);
              uVar13 = sqlite3ColumnColl(lVar26 + lVar23 + -8);
              iVar6 = sqlite3_stricmp(uVar12,uVar13);
              if (iVar6 != 0) {
                return 0;
              }
              if (((*(byte *)(lVar25 + lVar23) & 0xf) != 0) &&
                 ((*(byte *)(lVar26 + lVar23) & 0xf) == 0)) {
                return 0;
              }
              if ((lVar23 != 8) && ((*(ushort *)(lVar25 + lVar23 + 6) & 0x60) == 0)) {
                uVar4 = *(ushort *)(lVar25 + lVar23 + 4);
                if ((uVar4 == 0) ||
                   (((*(char *)((long)param_2 + 0x3f) != '\0' ||
                     (piVar14 = (int *)param_2[10], piVar14 == (int *)0x0)) ||
                    (*piVar14 < (int)(uint)uVar4)))) {
                  lVar25 = 0;
                }
                else {
                  lVar25 = *(long *)(piVar14 + (ulong)uVar4 * 6 + -4);
                }
                uVar4 = *(ushort *)(lVar26 + lVar23 + 4);
                if (((uVar4 == 0) || (*(char *)((long)puVar10 + 0x3f) != '\0')) ||
                   ((piVar14 = (int *)puVar10[10], piVar14 == (int *)0x0 ||
                    (*piVar14 < (int)(uint)uVar4)))) {
                  if (lVar25 != 0) {
                    return 0;
                  }
                }
                else {
                  if ((lVar25 == 0) == (*(long *)(piVar14 + (ulong)uVar4 * 6 + -4) != 0)) {
                    return 0;
                  }
                  if ((lVar25 != 0) &&
                     (iVar6 = strcmp(*(char **)(lVar25 + 8),
                                     *(char **)(*(long *)(piVar14 + (ulong)uVar4 * 6 + -4) + 8)),
                     iVar6 != 0)) {
                    return 0;
                  }
                }
              }
              lVar20 = lVar20 + 1;
              lVar23 = lVar23 + 0x10;
            } while (lVar20 < *(short *)((long)param_2 + 0x36));
          }
          lVar20 = param_2[2];
          if (lVar20 == 0) {
            bVar5 = false;
          }
          else {
            bVar5 = false;
            do {
              lVar23 = puVar10[2];
              if (*(char *)(lVar20 + 0x62) != '\0') {
                bVar5 = true;
              }
              if (lVar23 == 0) {
                return 0;
              }
              while (uVar12 = xferCompatibleIndex(lVar20,lVar23), (int)uVar12 == 0) {
                lVar23 = *(long *)(lVar23 + 0x28);
                if (lVar23 == 0) {
                  return uVar12;
                }
              }
              if ((*(int *)(lVar23 + 0x58) == *(int *)(lVar20 + 0x58)) &&
                 (puVar10[0xc] == param_2[0xc])) {
                if (DAT_011186d8 == (code *)0x0) {
                  return 0;
                }
                uVar12 = (*DAT_011186d8)(0x19b);
                if ((int)uVar12 == 0) {
                  return uVar12;
                }
              }
              lVar20 = *(long *)(lVar20 + 0x28);
            } while (lVar20 != 0);
          }
          if ((param_2[4] == 0) ||
             (iVar6 = sqlite3ExprListCompare(puVar10[4],param_2[4],0xffffffff), iVar6 == 0)) {
            uVar15 = *(ulong *)(lVar24 + 0x30);
            if (((uint)uVar15 >> 0xe & 1) == 0) {
              if ((uVar15 >> 0x20 & 1) != 0) {
                return 0;
              }
            }
            else {
              if ((uVar15 >> 0x20 & 1) != 0) {
                return 0;
              }
              if (param_2[9] != 0) {
                return 0;
              }
            }
            if (puVar10[0xc] == 0) {
              iVar6 = -0x8000;
            }
            else {
              iVar6 = -1;
              plVar11 = (long *)(*(long *)(lVar24 + 0x20) + 0x18);
              do {
                lVar20 = *plVar11;
                iVar6 = iVar6 + 1;
                plVar11 = plVar11 + 4;
              } while (lVar20 != puVar10[0xc]);
            }
            plVar11 = (long *)sqlite3GetVdbe(param_1);
            sqlite3CodeVerifySchema(param_1,iVar6);
            iVar2 = *(int *)((long)param_1 + 0x34);
            *(int *)((long)param_1 + 0x34) = iVar2 + 2;
            uVar7 = autoIncBegin(param_1,param_5,param_2);
            if (*(char *)((long)param_1 + 0x1f) == '\0') {
              iVar22 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar22;
            }
            else {
              bVar3 = *(char *)((long)param_1 + 0x1f) - 1;
              *(byte *)((long)param_1 + 0x1f) = bVar3;
              iVar22 = *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200);
            }
            sqlite3VdbeAddOp2(plVar11,0x49,0,iVar22);
            if (*(char *)((long)param_1 + 0x1f) == '\0') {
              local_70 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = local_70;
            }
            else {
              bVar3 = *(char *)((long)param_1 + 0x1f) - 1;
              *(byte *)((long)param_1 + 0x1f) = bVar3;
              local_70 = *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200);
            }
            sqlite3OpenTable(param_1,iVar2 + 1,param_5,param_2,0x65);
            if (((*(byte *)(lVar24 + 0x2c) >> 2 & 1) != 0) ||
               ((((-1 < *(short *)((long)param_2 + 0x34) || (param_2[2] == 0)) && (!bVar5)) &&
                (0xfffffffd < param_4 - 3)))) {
              local_74 = 0;
            }
            else {
              iVar8 = sqlite3VdbeAddOp2(plVar11,0x26,iVar2 + 1,0);
              local_74 = sqlite3VdbeAddOp0(plVar11,0xb);
              if (*(char *)(*plVar11 + 99) == '\0') {
                iVar1 = (int)plVar11[0x13] + -1;
                if (-1 < iVar8) {
                  iVar1 = iVar8;
                }
                puVar16 = (undefined1 *)(plVar11[0x12] + (long)iVar1 * 0x18);
              }
              else {
                puVar16 = &sqlite3VdbeGetOp_dummy;
              }
              *(int *)(puVar16 + 8) = (int)plVar11[0x13];
            }
            if (*(char *)(puVar10 + 6) < '\0') {
              sqlite3TableLock(param_1,param_5,*(undefined4 *)(param_2 + 5),1,*param_2);
              sqlite3TableLock(param_1,iVar6,*(undefined4 *)(puVar10 + 5),0,*puVar10);
              local_78 = 0;
            }
            else {
              sqlite3OpenTable(param_1,iVar2,iVar6,puVar10,100);
              local_78 = sqlite3VdbeAddOp2(plVar11,0x26,iVar2,0);
              if (*(short *)((long)param_2 + 0x34) < 0) {
                if ((param_2[2] == 0) && ((*(byte *)(lVar24 + 0x2c) >> 3 & 1) == 0)) {
                  uVar12 = 0x7d;
                  iVar8 = iVar2 + 1;
                }
                else {
                  uVar12 = 0x85;
                  iVar8 = iVar2;
                }
                uVar9 = sqlite3VdbeAddOp2(plVar11,uVar12,iVar8,local_70);
              }
              else {
                uVar9 = sqlite3VdbeAddOp2(plVar11,0x85,iVar2,local_70);
                if ((*(byte *)(lVar24 + 0x2c) >> 2 & 1) == 0) {
                  iVar8 = sqlite3VdbeAddOp3(plVar11,0x21,iVar2 + 1,0,local_70);
                  sqlite3RowidConstraint(param_1,param_4,param_2);
                  if (*(char *)(*plVar11 + 99) == '\0') {
                    iVar1 = (int)plVar11[0x13] + -1;
                    if (-1 < iVar8) {
                      iVar1 = iVar8;
                    }
                    puVar16 = (undefined1 *)(plVar11[0x12] + (long)iVar1 * 0x18);
                  }
                  else {
                    puVar16 = &sqlite3VdbeGetOp_dummy;
                  }
                  *(int *)(puVar16 + 8) = (int)plVar11[0x13];
                }
                autoIncStep(param_1,uVar7,local_70);
              }
              if ((*(byte *)(lVar24 + 0x2c) >> 2 & 1) == 0) {
                uVar21 = 0xa9;
              }
              else {
                sqlite3VdbeAddOp1(plVar11,0x87,iVar2 + 1);
                uVar21 = 0x98;
              }
              sqlite3VdbeAddOp3(plVar11,0x7f,iVar2 + 1,iVar2,local_70);
              sqlite3VdbeAddOp3(plVar11,0x7e,iVar2 + 1,iVar22,local_70);
              if ((*(byte *)(lVar24 + 0x2c) >> 2 & 1) == 0) {
                sqlite3VdbeChangeP4(plVar11,0xffffffff,param_2,0xfffffffa);
              }
              if (0 < (int)*(uint *)(plVar11 + 0x13)) {
                *(undefined2 *)(plVar11[0x12] + (ulong)*(uint *)(plVar11 + 0x13) * 0x18 + -0x16) =
                     uVar21;
              }
              sqlite3VdbeAddOp2(plVar11,5,iVar2,uVar9);
              sqlite3VdbeAddOp2(plVar11,0x78,iVar2,0);
              sqlite3VdbeAddOp2(plVar11,0x78,iVar2 + 1,0);
            }
            for (lVar20 = param_2[2]; lVar20 != 0; lVar20 = *(long *)(lVar20 + 0x28)) {
              lVar23 = puVar10[2];
              while ((lVar23 != 0 && (iVar8 = xferCompatibleIndex(lVar20,lVar23), iVar8 == 0))) {
                lVar23 = *(long *)(lVar23 + 0x28);
              }
              sqlite3VdbeAddOp3(plVar11,100,iVar2,*(undefined4 *)(lVar23 + 0x58),iVar6);
              sqlite3VdbeSetP4KeyInfo(param_1,lVar23);
              sqlite3VdbeAddOp3(plVar11,0x65,iVar2 + 1,*(undefined4 *)(lVar20 + 0x58),param_5);
              sqlite3VdbeSetP4KeyInfo(param_1,lVar20);
              if (0 < (int)*(uint *)(plVar11 + 0x13)) {
                *(undefined2 *)(plVar11[0x12] + (ulong)*(uint *)(plVar11 + 0x13) * 0x18 + -0x16) = 1
                ;
              }
              iVar8 = sqlite3VdbeAddOp2(plVar11,0x26,iVar2,0);
              if ((*(byte *)(lVar24 + 0x2c) >> 2 & 1) == 0) {
                if (-1 < *(char *)(puVar10 + 6)) goto LAB_010e2db0;
                uVar21 = 8;
                if ((*(ushort *)(lVar20 + 99) & 3) == 2) {
                  uVar21 = 9;
                }
LAB_010e2db4:
                sqlite3VdbeAddOp3(plVar11,0x84,iVar2,iVar22,1);
              }
              else {
                uVar4 = *(ushort *)(lVar23 + 0x60);
                if (uVar4 != 0) {
                  uVar15 = 0;
LAB_010e2d28:
                  pbVar17 = *(byte **)(*(long *)(lVar23 + 0x40) + uVar15 * 8);
                  if (pbVar17 != (byte *)0x0) {
                    pcVar18 = "BINARY";
                    do {
                      bVar3 = *pcVar18;
                      if (bVar3 == *pbVar17) {
                        if (bVar3 == 0) goto code_r0x010e2d68;
                      }
                      else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar17]) break;
                      pcVar18 = pcVar18 + 1;
                      pbVar17 = pbVar17 + 1;
                    } while( true );
                  }
                  goto LAB_010e2d7c;
                }
                uVar15 = 0;
LAB_010e2d7c:
                if ((uint)uVar15 != (uint)uVar4) {
LAB_010e2db0:
                  uVar21 = 8;
                  goto LAB_010e2db4;
                }
LAB_010e2d84:
                sqlite3VdbeAddOp1(plVar11,0x87,iVar2 + 1);
                sqlite3VdbeAddOp2(plVar11,0x7f,iVar2 + 1,iVar2);
                uVar21 = 0x98;
              }
              sqlite3VdbeAddOp2(plVar11,0x88,iVar2 + 1,iVar22);
              if (0 < (int)*(uint *)(plVar11 + 0x13)) {
                *(undefined2 *)(plVar11[0x12] + (ulong)*(uint *)(plVar11 + 0x13) * 0x18 + -0x16) =
                     uVar21;
              }
              sqlite3VdbeAddOp2(plVar11,5,iVar2,iVar8 + 1);
              puVar16 = &sqlite3VdbeGetOp_dummy;
              if (*(char *)(*plVar11 + 99) == '\0') {
                iVar1 = (int)plVar11[0x13] + -1;
                if (-1 < iVar8) {
                  iVar1 = iVar8;
                }
                puVar16 = (undefined1 *)(plVar11[0x12] + (long)iVar1 * 0x18);
              }
              *(int *)(puVar16 + 8) = (int)plVar11[0x13];
              sqlite3VdbeAddOp2(plVar11,0x78,iVar2,0);
              sqlite3VdbeAddOp2(plVar11,0x78,iVar2 + 1,0);
            }
            if (local_78 != 0) {
              if (*(char *)(*plVar11 + 99) == '\0') {
                iVar6 = (int)plVar11[0x13] + -1;
                if (-1 < local_78) {
                  iVar6 = local_78;
                }
                puVar16 = (undefined1 *)(plVar11[0x12] + (long)iVar6 * 0x18);
              }
              else {
                puVar16 = &sqlite3VdbeGetOp_dummy;
              }
              *(int *)(puVar16 + 8) = (int)plVar11[0x13];
            }
            if (local_70 != 0) {
              bVar3 = *(byte *)((long)param_1 + 0x1f);
              if (bVar3 < 8) {
                *(byte *)((long)param_1 + 0x1f) = bVar3 + 1;
                *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200) = local_70;
              }
            }
            if (iVar22 != 0) {
              bVar3 = *(byte *)((long)param_1 + 0x1f);
              if (bVar3 < 8) {
                *(byte *)((long)param_1 + 0x1f) = bVar3 + 1;
                *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200) = iVar22;
              }
            }
            if (local_74 == 0) {
              return 1;
            }
            if (param_1[0x13] != 0) {
              autoIncrementEnd(param_1);
            }
            sqlite3VdbeAddOp2(plVar11,0x45,0,0);
            if (*(char *)(*plVar11 + 99) == '\0') {
              iVar6 = (int)plVar11[0x13] + -1;
              if (-1 < local_74) {
                iVar6 = local_74;
              }
              puVar16 = (undefined1 *)(plVar11[0x12] + (long)iVar6 * 0x18);
            }
            else {
              puVar16 = &sqlite3VdbeGetOp_dummy;
            }
            *(int *)(puVar16 + 8) = (int)plVar11[0x13];
            sqlite3VdbeAddOp2(plVar11,0x78,iVar2 + 1,0);
          }
        }
      }
    }
  }
  return 0;
code_r0x010e2584:
  if (lVar25 == lVar23) {
LAB_010e2524:
    if ((*(char *)(lVar26 + 0x10) != -0x6b) || (*(long *)(lVar24 + 0x230) != 0)) goto LAB_010e2508;
    uVar12 = *param_2;
    *(long *)(lVar26 + 0x30) = lVar25;
    *(undefined8 *)(lVar26 + 8) = uVar12;
  }
  *(long *)(lVar26 + 0x40) = lVar20;
  lVar20 = lVar26;
LAB_010e2508:
  plVar11 = (long *)*plVar11;
  if (plVar11 == (long *)0x0) goto LAB_010e2598;
  goto LAB_010e2514;
code_r0x010e2d68:
  uVar15 = uVar15 + 1;
  if (uVar15 == uVar4) goto LAB_010e2d84;
  goto LAB_010e2d28;
}

