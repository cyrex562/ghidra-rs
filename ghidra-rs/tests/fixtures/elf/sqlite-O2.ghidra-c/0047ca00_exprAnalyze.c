
void exprAnalyze(undefined8 param_1,long *param_2,int param_3)

{
  long *plVar1;
  undefined2 uVar2;
  ushort uVar3;
  int iVar4;
  long *plVar5;
  byte *pbVar6;
  undefined8 uVar7;
  int *piVar8;
  code *pcVar9;
  byte bVar10;
  byte bVar11;
  char cVar12;
  char cVar13;
  uint uVar14;
  int iVar15;
  undefined4 uVar16;
  uint uVar17;
  long lVar18;
  undefined8 *puVar19;
  ulong uVar20;
  ulong uVar21;
  ulong uVar22;
  byte *pbVar23;
  undefined8 uVar24;
  undefined8 uVar25;
  long lVar26;
  long *plVar27;
  long *plVar28;
  size_t sVar29;
  long lVar30;
  undefined8 *puVar31;
  undefined8 *puVar32;
  undefined1 *puVar33;
  byte bVar34;
  long lVar35;
  byte bVar36;
  short sVar37;
  long lVar38;
  int iVar39;
  char *pcVar40;
  long lVar41;
  undefined8 *puVar42;
  undefined **ppuVar43;
  long *plVar44;
  long lVar45;
  char *pcVar46;
  undefined1 uVar47;
  short sVar48;
  long lVar49;
  long *plVar50;
  uint uVar51;
  long *plVar52;
  ushort uVar53;
  ushort uVar54;
  int iVar55;
  char *pcVar56;
  long in_FS_OFFSET;
  bool bVar57;
  ulong local_e0;
  ulong local_c0;
  ulong local_b8;
  int local_a0;
  undefined1 local_70 [8];
  byte *local_68;
  uint local_60;
  undefined4 local_50;
  undefined4 uStack_4c;
  undefined2 local_44;
  byte local_42;
  undefined1 local_41;
  long local_40;
  
  bVar34 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  plVar44 = (long *)*param_2;
  plVar5 = (long *)*plVar44;
  lVar26 = *plVar5;
  if (*(char *)(lVar26 + 99) != '\0') goto LAB_0047cce7;
  plVar1 = plVar44 + 0x4a;
  local_e0 = 0;
  lVar18 = (long)param_3 * 0x38;
  puVar19 = (undefined8 *)(lVar18 + param_2[4]);
  pbVar6 = (byte *)*puVar19;
  if (*(long *)(pbVar6 + 0x10) != 0) {
    local_e0 = sqlite3WhereExprUsageNN();
  }
  bVar10 = *pbVar6;
  if (bVar10 == 0x31) {
    iVar15 = sqlite3ExprCheckIN(plVar5,pbVar6);
    if (iVar15 != 0) goto LAB_0047cce7;
    piVar8 = *(int **)(pbVar6 + 0x20);
    if ((pbVar6[5] & 8) == 0) {
      uVar20 = 0;
      if ((piVar8 != (int *)0x0) && (iVar15 = *piVar8, 0 < iVar15)) {
        uVar20 = 0;
        plVar27 = (long *)(piVar8 + 2);
        do {
          if (*plVar27 != 0) {
            uVar21 = sqlite3WhereExprUsageNN(plVar1);
            uVar20 = uVar20 | uVar21;
          }
          plVar27 = plVar27 + 3;
        } while (plVar27 != (long *)(piVar8 + (long)iVar15 * 6 + 2));
      }
    }
    else {
      uVar20 = exprSelectUsage(plVar1);
    }
  }
  else {
    uVar20 = 0;
    if ((bVar10 != 0x32) && (*(long *)(pbVar6 + 0x18) != 0)) {
      uVar20 = sqlite3WhereExprUsageNN(plVar1);
    }
  }
  puVar19[5] = uVar20;
  *(undefined4 *)(plVar44 + 0x4a) = 0;
  uVar21 = sqlite3WhereExprUsageNN(plVar1,pbVar6);
  if ((int)plVar44[0x4a] != 0) {
    *(ushort *)((long)puVar19 + 0x12) = *(ushort *)((long)puVar19 + 0x12) | 0x1000;
  }
  uVar51 = *(uint *)(pbVar6 + 4);
  if ((uVar51 & 1) != 0) {
    if (0 < *(int *)((long)plVar44 + 0x254)) {
      lVar45 = 0;
      do {
        if (*(int *)(pbVar6 + 0x34) == *(int *)((long)plVar44 + lVar45 * 4 + 600)) {
          uVar22 = 1L << ((byte)lVar45 & 0x3f);
          uVar21 = uVar21 | uVar22;
          local_c0 = uVar22 - 1;
          if (uVar21 >> 1 < uVar22) goto LAB_0047cb09;
          break;
        }
        lVar45 = lVar45 + 1;
      } while (lVar45 != *(int *)((long)plVar44 + 0x254));
    }
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3ErrorMsg(plVar5,"ON clause references tables to its right");
      return;
    }
    goto LAB_0047eb15;
  }
  local_c0 = 0;
LAB_0047cb09:
  uVar14 = bVar10 - 0x2d;
  puVar19[6] = uVar21;
  puVar19[3] = 0xffffffffffffffff;
  *(undefined2 *)((long)puVar19 + 0x14) = 0;
  if (((byte)uVar14 < 0xd) && ((0x1f31UL >> ((ulong)uVar14 & 0x3f) & 1) != 0)) {
    for (lVar45 = *(long *)(pbVar6 + 0x10); (lVar45 != 0 && ((*(byte *)(lVar45 + 5) & 0x10) != 0));
        lVar45 = *(long *)(lVar45 + 0x10)) {
    }
    for (lVar38 = *(long *)(pbVar6 + 0x18); (lVar38 != 0 && ((*(byte *)(lVar38 + 5) & 0x10) != 0));
        lVar38 = *(long *)(lVar38 + 0x10)) {
    }
    uVar53 = (-(ushort)((uVar20 & local_e0) == 0) & 0x17ff) + 0x800;
    if (0 < *(int *)((long)puVar19 + 0x24)) {
      lVar45 = *(long *)(*(long *)(lVar45 + 0x20) +
                         (long)(*(int *)((long)puVar19 + 0x24) + -1) * 0x18 + 8);
    }
    local_50 = 0;
    uStack_4c = 0;
    iVar15 = exprMightBeIndexed(param_1,local_e0,&local_50,lVar45);
    if (iVar15 != 0) {
      *(ulong *)((long)puVar19 + 0x1c) = CONCAT44(uStack_4c,local_50);
      if (bVar10 == 0x31) {
        *(ushort *)((long)puVar19 + 0x14) = uVar53 & 1;
        if (lVar38 == 0) goto LAB_0047ce12;
LAB_0047cdcf:
        iVar15 = exprMightBeIndexed(param_1,puVar19[5],&local_50,lVar38);
        if (iVar15 != 0) {
          uVar24 = CONCAT44(uStack_4c,local_50);
          goto LAB_0047d104;
        }
        goto LAB_0047cdff;
      }
      if (bVar10 != 0x32) {
        if (bVar10 == 0x2d) {
          *(ushort *)((long)puVar19 + 0x14) = uVar53 & 0x80;
          goto LAB_0047d0b3;
        }
        *(ushort *)((long)puVar19 + 0x14) = (ushort)(2 << (bVar10 - 0x35 & 0x1f)) & uVar53;
        goto joined_r0x0047cc58;
      }
      *(ushort *)((long)puVar19 + 0x14) = uVar53 & 0x100;
      if (((lVar38 != 0) &&
          (iVar15 = exprMightBeIndexed(param_1,puVar19[5],&local_50,lVar38), iVar15 != 0)) &&
         (uVar24 = CONCAT44(uStack_4c,local_50), (*(byte *)(lVar38 + 4) & 8) == 0))
      goto LAB_0047d10f;
LAB_0047ce05:
      uVar51 = *(uint *)(pbVar6 + 4);
      if (((uVar51 & 1) == 0) && (iVar15 = sqlite3ExprCanBeNull(), iVar15 == 0)) {
        *pbVar6 = 0xa9;
        *(char **)(pbVar6 + 8) = "false";
        *(uint *)(pbVar6 + 4) = uVar51 | 0x20000000;
        puVar19[6] = 0;
        *(undefined2 *)((long)puVar19 + 0x14) = 0;
        goto LAB_0047ccd0;
      }
LAB_0047ce12:
      bVar10 = *pbVar6;
      cVar12 = (char)param_2[2];
LAB_0047cca0:
      if ((bVar10 - 0x2d & 0xf7) != 0) {
        if (bVar10 != 0x31) {
          if (cVar12 != ',') goto LAB_0047ccd0;
          if (bVar10 == 0xab) {
            piVar8 = *(int **)(pbVar6 + 0x20);
            if ((piVar8 != (int *)0x0) && (*piVar8 == 2)) {
              pcVar46 = *(char **)(piVar8 + 8);
              if ((*pcVar46 == -0x5a) &&
                 ((*(long *)(pcVar46 + 0x40) != 0 &&
                  (*(char *)(*(long *)(pcVar46 + 0x40) + 0x3f) == '\x01')))) {
                iVar15 = 0;
                ppuVar43 = &aOp_51;
LAB_0047e3b8:
                lVar45 = 0;
                do {
                  bVar34 = *(byte *)(*(long *)(pbVar6 + 8) + lVar45);
                  if (bVar34 == (*ppuVar43)[lVar45]) {
                    if (bVar34 == 0) {
                      pcVar40 = *(char **)(piVar8 + 2);
                      uVar47 = (&DAT_004d7bc8)[(long)iVar15 * 0x10];
                      uVar51 = 0;
                      goto LAB_0047d303;
                    }
                  }
                  else if (sqlite3UpperToLower[bVar34] !=
                           sqlite3UpperToLower[(byte)(*ppuVar43)[lVar45]]) goto LAB_0047e400;
                  lVar45 = lVar45 + 1;
                } while( true );
              }
LAB_0047e21d:
              pcVar46 = *(char **)(piVar8 + 2);
              if (((*pcVar46 == -0x5a) && (lVar45 = *(long *)(pcVar46 + 0x40), lVar45 != 0)) &&
                 (*(char *)(lVar45 + 0x3f) == '\x01')) {
                plVar44 = *(long **)(lVar45 + 0x50);
                while( true ) {
                  if (plVar44 == (long *)0x0) {
                    /* WARNING: Does not return */
                    pcVar9 = (code *)invalidInstructionException();
                    (*pcVar9)();
                  }
                  if (lVar26 == *plVar44) break;
                  plVar44 = (long *)plVar44[5];
                }
                pcVar9 = *(code **)(*(long *)plVar44[2] + 0x90);
                if ((pcVar9 != (code *)0x0) &&
                   (iVar15 = (*pcVar9)((long *)plVar44[2],2,*(undefined8 *)(pbVar6 + 8),local_70,
                                       &local_68), 0x95 < iVar15)) {
                  pcVar40 = *(char **)(piVar8 + 8);
                  uVar47 = (undefined1)iVar15;
                  uVar51 = 0;
                  goto LAB_0047d303;
                }
              }
            }
            goto LAB_0047ccd0;
          }
          if ((bVar10 != 0x34) && (bVar10 != 0xaa)) {
            if (bVar10 == 0x33) {
              pcVar40 = *(char **)(pbVar6 + 0x10);
              goto LAB_0047d2be;
            }
            goto LAB_0047ccd0;
          }
          pcVar40 = *(char **)(pbVar6 + 0x10);
          pcVar46 = *(char **)(pbVar6 + 0x18);
          pcVar56 = pcVar46;
          if (*pcVar40 == -0x5a) {
            lVar45 = *(long *)(pcVar40 + 0x40);
            if (lVar45 != 0) goto LAB_0047e31e;
            if (pcVar46 == (char *)0x0) goto LAB_0047ccd0;
            if (*pcVar46 == -0x5a) goto LAB_0047e350;
            uVar51 = 0xffffffff;
            uVar14 = 0;
            if (bVar10 == 0x34) goto LAB_0047ccd0;
            goto LAB_0047e341;
          }
          if (pcVar46 == (char *)0x0) goto LAB_0047ccd0;
          if (*pcVar46 == -0x5a) {
LAB_0047e350:
            uVar51 = 0;
            goto LAB_0047e352;
          }
          if (bVar10 == 0x34) goto LAB_0047ccd0;
          uVar51 = 0xffffffff;
          uVar14 = 0;
          goto LAB_0047e2fa;
        }
        if ((((*(int *)((long)puVar19 + 0x24) == 0) &&
             (pcVar40 = *(char **)(pbVar6 + 0x10), *pcVar40 == -0x50)) &&
            (((pbVar6[5] & 8) != 0 &&
             ((*(long *)(*(long *)(pbVar6 + 0x20) + 0x50) == 0 &&
              (*(long *)(*(long *)(pbVar6 + 0x20) + 0x70) == 0)))))) && (cVar12 == ',')) {
          cVar12 = *pcVar40;
          iVar15 = 0;
          while( true ) {
            if (cVar12 == -0x51) {
              cVar12 = pcVar40[2];
            }
            if (cVar12 == -0x50) {
              iVar39 = **(int **)(pcVar40 + 0x20);
            }
            else {
              iVar39 = 1;
              if (cVar12 == -0x77) {
                iVar39 = **(int **)(*(long *)(pcVar40 + 0x20) + 0x20);
              }
            }
            if (iVar39 <= iVar15) break;
            iVar15 = iVar15 + 1;
            iVar39 = whereClauseInsert(param_2,pbVar6,2);
            *(int *)(param_2[4] + 0x24 + (long)iVar39 * 0x38) = iVar15;
            exprAnalyze(param_1,param_2,iVar39);
            lVar45 = (long)iVar39 * 0x38 + param_2[4];
            lVar26 = param_2[4] + lVar18;
            uVar2 = *(undefined2 *)(lVar26 + 0x10);
            *(int *)(lVar45 + 0x18) = param_3;
            *(undefined2 *)(lVar45 + 0x10) = uVar2;
            pcVar40 = (char *)(lVar26 + 0x16);
            *pcVar40 = *pcVar40 + '\x01';
            pcVar40 = *(char **)(pbVar6 + 0x10);
            cVar12 = *pcVar40;
          }
        }
        goto LAB_0047ccd0;
      }
      pcVar40 = *(char **)(pbVar6 + 0x10);
      cVar13 = *pcVar40;
      if (cVar13 == -0x51) {
        cVar13 = pcVar40[2];
      }
      if (cVar13 == -0x50) {
        iVar15 = **(int **)(pcVar40 + 0x20);
      }
      else {
        if (cVar13 != -0x77) goto LAB_0047ccd0;
        iVar15 = **(int **)(*(long *)(pcVar40 + 0x20) + 0x20);
      }
      if (iVar15 < 2) goto LAB_0047ccd0;
      pcVar46 = *(char **)(pbVar6 + 0x18);
      cVar13 = *pcVar46;
      if (cVar13 == -0x51) {
        cVar13 = pcVar46[2];
      }
      if (cVar13 == -0x50) {
        iVar39 = **(int **)(pcVar46 + 0x20);
      }
      else {
        if (cVar13 != -0x77) goto LAB_0047ccd0;
        iVar39 = **(int **)(*(long *)(pcVar46 + 0x20) + 0x20);
      }
      if ((iVar15 != iVar39) ||
         ((((pcVar40[5] & 8U) != 0 && ((pcVar46[5] & 8U) != 0)) || (cVar12 != ','))))
      goto LAB_0047ccd0;
      iVar39 = 0;
      while( true ) {
        uVar24 = sqlite3ExprForVectorField(plVar5,pcVar40,iVar39,iVar15);
        uVar25 = sqlite3ExprForVectorField(plVar5,*(undefined8 *)(pbVar6 + 0x18),iVar39,iVar15);
        lVar26 = sqlite3PExpr(plVar5,*pbVar6,uVar24,uVar25);
        if (lVar26 != 0) {
          *(uint *)(lVar26 + 4) = *(uint *)(lVar26 + 4) | *(uint *)(pbVar6 + 4) & 1;
          *(undefined4 *)(lVar26 + 0x34) = *(undefined4 *)(pbVar6 + 0x34);
        }
        iVar39 = iVar39 + 1;
        uVar16 = whereClauseInsert(param_2,lVar26,1);
        exprAnalyze(param_1,param_2,uVar16);
        if (iVar39 == iVar15) break;
        pcVar40 = *(char **)(pbVar6 + 0x10);
      }
      lVar18 = lVar18 + param_2[4];
      *(ushort *)(lVar18 + 0x12) = *(ushort *)(lVar18 + 0x12) | 6;
      *(undefined2 *)(lVar18 + 0x14) = 0;
      goto LAB_0047ccde;
    }
    if (bVar10 != 0x2d) {
      if (lVar38 != 0) goto LAB_0047cdcf;
LAB_0047cdff:
      if (bVar10 == 0x32) goto LAB_0047ce05;
      goto LAB_0047ce12;
    }
LAB_0047d0b3:
    *(ushort *)((long)puVar19 + 0x12) = *(ushort *)((long)puVar19 + 0x12) | 0x800;
joined_r0x0047cc58:
    if ((lVar38 == 0) ||
       (iVar15 = exprMightBeIndexed(param_1,puVar19[5],&local_50,lVar38), iVar15 == 0))
    goto LAB_0047ce12;
    uVar24 = CONCAT44(uStack_4c,local_50);
LAB_0047d104:
    if ((*(byte *)(lVar38 + 4) & 8) != 0) goto LAB_0047cdff;
LAB_0047d10f:
    if (*(int *)((long)puVar19 + 0x1c) < 0) {
      pbVar23 = pbVar6;
      puVar42 = puVar19;
      goto LAB_0047ddee;
    }
    pbVar23 = (byte *)exprDup(lVar26,pbVar6,0,0);
    if (*(char *)(lVar26 + 99) == '\0') {
      iVar15 = whereClauseInsert(param_2,pbVar23,3);
      if (iVar15 != 0) {
        puVar42 = (undefined8 *)((long)iVar15 * 0x38 + param_2[4]);
        puVar19 = (undefined8 *)(param_2[4] + lVar18);
        *(int *)(puVar42 + 3) = param_3;
        *(undefined2 *)(puVar42 + 2) = *(undefined2 *)(puVar19 + 2);
        *(char *)((long)puVar19 + 0x16) = *(char *)((long)puVar19 + 0x16) + '\x01';
        if (bVar10 == 0x2d) {
          *(ushort *)((long)puVar42 + 0x12) = *(ushort *)((long)puVar42 + 0x12) | 0x800;
        }
        *(ushort *)((long)puVar19 + 0x12) = *(ushort *)((long)puVar19 + 0x12) | 8;
        if ((*(byte *)(*plVar5 + 0x5c) & 0x80) == 0) {
          if ((*pbVar23 - 0x2d & 0xf7) != 0) goto LAB_0047ddee;
          uVar51 = *(uint *)(pbVar23 + 4);
          if ((uVar51 & 1) != 0) goto LAB_0047ddee;
          uVar25 = *(undefined8 *)(pbVar23 + 0x10);
          cVar12 = sqlite3ExprAffinity(uVar25);
          uVar7 = *(undefined8 *)(pbVar23 + 0x18);
          cVar13 = sqlite3ExprAffinity(uVar7);
          if (cVar12 != cVar13) {
            if ('B' < cVar12) {
              if ('B' < cVar13) goto LAB_0047dfed;
            }
            goto LAB_0047ddee;
          }
LAB_0047dfed:
          if ((uVar51 & 0x200) == 0) {
            lVar45 = sqlite3BinaryCompareCollSeq(plVar5,uVar25,uVar7);
          }
          else {
            lVar45 = sqlite3BinaryCompareCollSeq(plVar5,uVar7,uVar25);
          }
          if ((lVar45 != 0) && (*(code **)(lVar45 + 0x18) != binCollFunc)) {
            uVar25 = *(undefined8 *)(pbVar23 + 0x18);
            puVar31 = (undefined8 *)sqlite3ExprCollSeq(plVar5,*(undefined8 *)(pbVar23 + 0x10));
            if (puVar31 == (undefined8 *)0x0) {
              puVar31 = *(undefined8 **)(*plVar5 + 0x10);
            }
            puVar32 = (undefined8 *)sqlite3ExprCollSeq(plVar5,uVar25);
            if (puVar32 == (undefined8 *)0x0) {
              puVar32 = *(undefined8 **)(*plVar5 + 0x10);
            }
            iVar15 = sqlite3StrICmp(*puVar31,*puVar32);
            if (iVar15 != 0) goto LAB_0047ddee;
          }
          *(ushort *)((long)puVar19 + 0x14) = *(ushort *)((long)puVar19 + 0x14) | 0x800;
          sVar48 = 0x800;
        }
        else {
LAB_0047ddee:
          sVar48 = 0;
        }
        uVar25 = *(undefined8 *)(pbVar23 + 0x10);
        pcVar40 = *(char **)(pbVar23 + 0x18);
        if ((**(char **)(pbVar23 + 0x10) == -0x50) || (*pcVar40 == -0x50)) {
LAB_0047de64:
          *(uint *)(pbVar23 + 4) = *(uint *)(pbVar23 + 4) ^ 0x200;
        }
        else {
          lVar45 = sqlite3BinaryCompareCollSeq(plVar5);
          lVar38 = sqlite3BinaryCompareCollSeq
                             (plVar5,*(undefined8 *)(pbVar23 + 0x18),*(undefined8 *)(pbVar23 + 0x10)
                             );
          uVar25 = *(undefined8 *)(pbVar23 + 0x10);
          pcVar40 = *(char **)(pbVar23 + 0x18);
          if (lVar45 != lVar38) goto LAB_0047de64;
        }
        bVar34 = *pbVar23;
        *(char **)(pbVar23 + 0x10) = pcVar40;
        *(undefined8 *)(pbVar23 + 0x18) = uVar25;
        if (0x35 < bVar34) {
          bVar34 = (bVar34 - 0x36 ^ 2) + 0x36;
          *pbVar23 = bVar34;
        }
        *(undefined8 *)((long)puVar42 + 0x1c) = uVar24;
        puVar42[5] = local_e0 | local_c0;
        puVar42[6] = uVar21;
        sVar37 = 1;
        if ((bVar34 != 0x31) && (sVar37 = 0x100, bVar34 != 0x32)) {
          sVar37 = 0x80;
          if (bVar34 != 0x2d) {
            sVar37 = (short)(2 << (bVar34 - 0x35 & 0x1f));
          }
        }
        *(ushort *)((long)puVar42 + 0x14) = sVar48 + sVar37 & uVar53;
        goto LAB_0047ce12;
      }
    }
    else if (pbVar23 != (byte *)0x0) {
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3ExprDeleteNN(lVar26,pbVar23);
        return;
      }
      goto LAB_0047eb15;
    }
  }
  else {
    bVar10 = *pbVar6;
    if (bVar10 == 0x30) {
      if ((char)param_2[2] != ',') goto LAB_0047ccd0;
      puVar33 = &ops_52;
      plVar44 = (long *)(*(long *)(pbVar6 + 0x20) + 8);
      do {
        uVar24 = 0;
        if (*plVar44 != 0) {
          uVar24 = exprDup(lVar26,*plVar44,0,0);
        }
        uVar25 = 0;
        if (*(long *)(pbVar6 + 0x10) != 0) {
          uVar25 = exprDup(lVar26,*(long *)(pbVar6 + 0x10),0,0);
        }
        lVar45 = sqlite3PExpr(plVar5,*puVar33,uVar25,uVar24);
        if (lVar45 != 0) {
          *(uint *)(lVar45 + 4) = *(uint *)(lVar45 + 4) | *(uint *)(pbVar6 + 4) & 1;
          *(undefined4 *)(lVar45 + 0x34) = *(undefined4 *)(pbVar6 + 0x34);
        }
        puVar33 = puVar33 + 1;
        iVar15 = whereClauseInsert(param_2,lVar45,3);
        plVar44 = plVar44 + 3;
        exprAnalyze(param_1,param_2,iVar15);
        puVar19 = (undefined8 *)(param_2[4] + lVar18);
        lVar45 = param_2[4] + (long)iVar15 * 0x38;
        *(int *)(lVar45 + 0x18) = param_3;
        *(undefined2 *)(lVar45 + 0x10) = *(undefined2 *)(puVar19 + 2);
        *(char *)((long)puVar19 + 0x16) = *(char *)((long)puVar19 + 0x16) + '\x01';
      } while (puVar33 != &DAT_004bb9da);
      bVar10 = *pbVar6;
      cVar12 = (char)param_2[2];
      goto LAB_0047cca0;
    }
    if (bVar10 == 0x2b) {
      puVar19 = (undefined8 *)*param_2;
      plVar52 = (long *)(lVar18 + param_2[4]);
      lVar45 = *plVar52;
      plVar44 = (long *)*puVar19;
      lVar38 = *plVar44;
      plVar27 = (long *)sqlite3DbMallocZero(lVar38,0x1f0);
      plVar52[4] = (long)plVar27;
      if (plVar27 != (long *)0x0) {
        *(ushort *)((long)plVar52 + 0x12) = *(ushort *)((long)plVar52 + 0x12) | 0x10;
        plVar27[5] = 0;
        plVar27[0x3c] = 0;
        puVar42 = (undefined8 *)((ulong)(plVar27 + 6) & 0xfffffffffffffff8);
        for (uVar20 = (ulong)(((int)(plVar27 + 5) -
                              (int)(undefined8 *)((ulong)(plVar27 + 6) & 0xfffffffffffffff8)) +
                              0x1c0U >> 3); uVar20 != 0; uVar20 = uVar20 - 1) {
          *puVar42 = 0;
          puVar42 = puVar42 + (ulong)bVar34 * -2 + 1;
        }
        plVar27[4] = (long)(plVar27 + 5);
        *plVar27 = (long)puVar19;
        *(undefined1 *)((long)plVar27 + 0x11) = 0;
        plVar27[1] = 0;
        *(undefined8 *)((long)plVar27 + 0x14) = 0x800000000;
        sqlite3WhereSplit(plVar27,lVar45,0x2b);
        iVar15 = *(int *)((long)plVar27 + 0x14) + -1;
        if (iVar15 < 0) {
          if (*(char *)(lVar38 + 99) == '\0') {
LAB_0047e422:
            plVar27[0x3d] = -1;
            uVar20 = 0xffffffffffffffff;
            *(undefined2 *)((long)plVar52 + 0x14) = 0x200;
            *(undefined4 *)((long)plVar52 + 0x1c) = 0xffffffff;
            *(undefined1 *)((long)param_2 + 0x11) = 1;
            if (*(int *)((long)plVar27 + 0x14) != 2) goto LAB_0047e45a;
LAB_0047ee32:
            plVar28 = (long *)plVar27[4];
            plVar52 = plVar28;
            if ((*(short *)((long)plVar28 + 0x14) != 0x400) ||
               ((0 < *(int *)(plVar28[4] + 0x14) &&
                (plVar52 = *(long **)(plVar28[4] + 0x20), plVar52 != (long *)0x0)))) {
              local_a0 = 1;
              do {
                uVar53 = *(ushort *)((long)plVar28 + 0x4c);
                if (uVar53 == 0x400) {
                  if (0 < *(int *)(plVar28[0xb] + 0x14)) {
                    plVar50 = *(long **)(plVar28[0xb] + 0x20);
                    lVar49 = 1;
                    if (plVar50 != (long *)0x0) goto LAB_0047f03d;
                  }
                }
                else if (((*(ushort *)((long)plVar28 + 0x4a) | *(ushort *)((long)plVar52 + 0x12)) &
                         0x80) == 0) {
                  uVar3 = *(ushort *)((long)plVar52 + 0x14);
                  plVar50 = plVar28 + 7;
                  iVar15 = 2;
                  lVar49 = 1;
                  uVar54 = uVar53 | uVar3;
                  do {
                    if ((((uVar3 & 0x3e) != 0) && ((uVar53 & 0x3e) != 0)) &&
                       (((uVar54 & 0xffe5) == 0 || ((uVar54 & 0xffd9) == 0)))) {
                      lVar41 = *plVar52;
                      lVar35 = *plVar50;
                      lVar30 = *(long *)(lVar41 + 0x10);
                      if ((lVar30 == 0) || (*(long *)(lVar35 + 0x10) == 0)) {
                        if (*(long *)(lVar35 + 0x10) == lVar30) goto LAB_0047ef35;
                      }
                      else {
                        iVar39 = sqlite3ExprCompare_part_0(0,lVar30);
                        if (iVar39 == 0) {
                          lVar35 = *plVar50;
                          lVar41 = *plVar52;
LAB_0047ef35:
                          lVar30 = *(long *)(lVar41 + 0x18);
                          if ((lVar30 == 0) || (*(long *)(lVar35 + 0x18) == 0)) {
                            if (*(long *)(lVar35 + 0x18) == lVar30) {
                              if ((uVar54 - 1 & uVar54) != 0) goto LAB_0047ef7c;
LAB_0047ef98:
                              pcVar40 = (char *)exprDup(**(undefined8 **)*param_2,lVar41,0);
                              if (pcVar40 != (char *)0x0) {
                                if (uVar54 == 2) {
                                  cVar12 = '5';
                                }
                                else {
                                  cVar12 = '5';
                                  do {
                                    bVar34 = cVar12 - 0x34;
                                    cVar12 = cVar12 + '\x01';
                                  } while ((uint)uVar54 != 2 << (bVar34 & 0x1f));
                                }
                                *pcVar40 = cVar12;
                                uVar16 = whereClauseInsert(param_2,pcVar40,3);
                                exprAnalyze(param_1,param_2,uVar16);
                              }
                            }
                          }
                          else {
                            iVar39 = sqlite3ExprCompare_part_0(0,lVar30);
                            if (iVar39 == 0) {
                              lVar41 = *plVar52;
                              if ((uVar54 - 1 & uVar54) != 0) {
LAB_0047ef7c:
                                uVar54 = (-(ushort)((uVar54 & 0x18) == 0) & 0x18) + 8;
                              }
                              if (lVar41 != 0) goto LAB_0047ef98;
                            }
                          }
                        }
                        plVar28 = (long *)plVar27[4];
                      }
                    }
                    do {
                      if ((*(short *)((long)plVar28 + 0x4c) != 0x400) ||
                         (*(int *)(plVar28[0xb] + 0x14) <= (int)lVar49)) goto LAB_0047f090;
                      lVar30 = lVar49 * 0x38;
                      lVar49 = (long)iVar15;
                      plVar50 = (long *)(lVar30 + *(long *)(plVar28[0xb] + 0x20));
LAB_0047f03d:
                      iVar15 = (int)lVar49 + 1;
                    } while (((*(ushort *)((long)plVar52 + 0x12) | *(ushort *)((long)plVar50 + 0x12)
                              ) & 0x80) != 0);
                    uVar3 = *(ushort *)((long)plVar52 + 0x14);
                    uVar53 = *(ushort *)((long)plVar50 + 0x14);
                    uVar54 = uVar3 | uVar53;
                  } while( true );
                }
LAB_0047f090:
                if ((*(short *)((long)plVar28 + 0x14) != 0x400) ||
                   (*(int *)(plVar28[4] + 0x14) <= local_a0)) break;
                lVar49 = (long)local_a0;
                local_a0 = local_a0 + 1;
                plVar52 = (long *)(lVar49 * 0x38 + *(long *)(plVar28[4] + 0x20));
              } while( true );
            }
            goto LAB_0047e800;
          }
        }
        else {
          do {
            exprAnalyze(param_1,plVar27,iVar15);
            bVar57 = iVar15 != 0;
            iVar15 = iVar15 + -1;
          } while (bVar57);
          if (*(char *)(lVar38 + 99) == '\0') {
            puVar42 = (undefined8 *)plVar27[4];
            if (*(int *)((long)plVar27 + 0x14) < 1) goto LAB_0047e422;
            uVar20 = 0xffffffffffffffff;
            iVar15 = *(int *)((long)plVar27 + 0x14) + -2;
            local_b8 = 0xffffffffffffffff;
            do {
              bVar10 = (byte)((uint)iVar15 >> 0x18);
              if ((*(ushort *)((long)puVar42 + 0x14) & 0x1ff) == 0) {
                plVar28 = (long *)sqlite3DbMallocRawNN(lVar38,0x1e8);
                if (plVar28 == (long *)0x0) {
                  bVar36 = (byte)~bVar10 >> 7;
                  uVar20 = 0;
                }
                else {
                  puVar42[4] = plVar28;
                  *(undefined2 *)((long)puVar42 + 0x14) = 0x400;
                  *(ushort *)((long)puVar42 + 0x12) = *(ushort *)((long)puVar42 + 0x12) | 0x20;
                  *(undefined4 *)((long)puVar42 + 0x1c) = 0xffffffff;
                  plVar28[5] = 0;
                  plVar28[0x3c] = 0;
                  puVar31 = (undefined8 *)((ulong)(plVar28 + 6) & 0xfffffffffffffff8);
                  for (uVar20 = (ulong)(((int)(plVar28 + 5) -
                                        (int)(undefined8 *)
                                             ((ulong)(plVar28 + 6) & 0xfffffffffffffff8)) + 0x1c0U
                                       >> 3); uVar20 != 0; uVar20 = uVar20 - 1) {
                    *puVar31 = 0;
                    puVar31 = puVar31 + (ulong)bVar34 * -2 + 1;
                  }
                  lVar49 = *param_2;
                  *(undefined1 *)((long)plVar28 + 0x11) = 0;
                  plVar28[4] = (long)(plVar28 + 5);
                  uVar24 = *puVar42;
                  *plVar28 = lVar49;
                  plVar28[1] = 0;
                  *(undefined8 *)((long)plVar28 + 0x14) = 0x800000000;
                  sqlite3WhereSplit(plVar28,uVar24,0x2c);
                  iVar39 = *(int *)((long)plVar28 + 0x14) + -1;
                  if (-1 < iVar39) {
                    do {
                      exprAnalyze(param_1,plVar28,iVar39);
                      bVar57 = iVar39 != 0;
                      iVar39 = iVar39 + -1;
                    } while (bVar57);
                  }
                  plVar28[1] = (long)param_2;
                  if ((*(char *)(lVar38 + 99) != '\0') || (*(int *)((long)plVar28 + 0x14) < 1)) {
LAB_0047d690:
                    plVar27[0x3d] = 0;
                    *(undefined2 *)((long)plVar52 + 0x14) = 0x200;
                    *(undefined4 *)((long)plVar52 + 0x1c) = 0xffffffff;
                    goto LAB_0047d6c0;
                  }
                  puVar31 = (undefined8 *)plVar28[4];
                  uVar20 = 0;
                  puVar32 = puVar31 + (long)*(int *)((long)plVar28 + 0x14) * 7;
                  do {
                    if (((((byte)(*(byte *)*puVar31 - 0x2d) < 0xd) &&
                         ((0x1f31UL >> ((ulong)(*(byte *)*puVar31 - 0x2d) & 0x3f) & 1) != 0)) ||
                        (*(short *)((long)puVar31 + 0x14) == 0x40)) &&
                       (0 < *(int *)((long)puVar19 + 0x254))) {
                      lVar49 = 0;
                      do {
                        if (*(int *)((long)puVar31 + 0x1c) ==
                            *(int *)((long)puVar19 + lVar49 * 4 + 600)) {
                          uVar20 = uVar20 | 1L << ((byte)lVar49 & 0x3f);
                          break;
                        }
                        lVar49 = lVar49 + 1;
                      } while (*(int *)((long)puVar19 + 0x254) != lVar49);
                    }
                    puVar31 = puVar31 + 7;
                  } while (puVar31 != puVar32);
                  local_b8 = local_b8 & uVar20;
                  bVar36 = local_b8 != 0 & (byte)~bVar10 >> 7;
                  uVar20 = 0;
                }
              }
              else {
                uVar53 = *(ushort *)((long)puVar42 + 0x12);
                bVar36 = (byte)~bVar10 >> 7;
                if ((uVar53 & 8) == 0) {
                  iVar39 = *(int *)((long)puVar19 + 0x254);
                  if (iVar39 < 1) {
                    if ((uVar53 & 2) == 0) goto LAB_0047d690;
                    uVar21 = 0;
                  }
                  else {
                    lVar49 = 0;
                    do {
                      if (*(int *)((long)puVar42 + 0x1c) ==
                          *(int *)((long)puVar19 + lVar49 * 4 + 600)) {
                        uVar21 = 1L << ((byte)lVar49 & 0x3f);
                        goto LAB_0047dc40;
                      }
                      lVar49 = lVar49 + 1;
                    } while (iVar39 != lVar49);
                    uVar21 = 0;
LAB_0047dc40:
                    if ((uVar53 & 2) != 0) {
                      lVar49 = 0;
                      do {
                        if (*(int *)((long)*(int *)(puVar42 + 3) * 0x38 + plVar27[4] + 0x1c) ==
                            *(int *)((long)puVar19 + lVar49 * 4 + 600)) {
                          uVar21 = uVar21 | 1L << ((byte)lVar49 & 0x3f);
                          break;
                        }
                        lVar49 = lVar49 + 1;
                      } while (iVar39 != lVar49);
                    }
                  }
                  local_b8 = local_b8 & uVar21;
                  uVar21 = uVar21 & uVar20;
                  bVar36 = local_b8 != 0 & (byte)~bVar10 >> 7;
                  uVar20 = 0;
                  if ((*(ushort *)((long)puVar42 + 0x14) & 2) != 0) {
                    uVar20 = uVar21;
                  }
                }
              }
              puVar42 = puVar42 + 7;
              iVar15 = iVar15 + -1;
            } while (bVar36 != 0);
            plVar27[0x3d] = local_b8;
            *(undefined2 *)((long)plVar52 + 0x14) = 0x200;
            *(undefined4 *)((long)plVar52 + 0x1c) = 0xffffffff;
            if ((local_b8 != 0) &&
               (*(undefined1 *)((long)param_2 + 0x11) = 1, *(int *)((long)plVar27 + 0x14) == 2))
            goto LAB_0047ee32;
LAB_0047e800:
            if (uVar20 != 0) {
LAB_0047e45a:
              iVar39 = 2;
              iVar15 = -1;
LAB_0047e480:
              iVar55 = *(int *)((long)plVar27 + 0x14) + -1;
              if (-1 < iVar55) {
                plVar52 = (long *)plVar27[4];
                do {
                  iVar4 = *(int *)((long)plVar52 + 0x1c);
                  *(ushort *)((long)plVar52 + 0x12) = *(ushort *)((long)plVar52 + 0x12) & 0xffbf;
                  if ((iVar4 != iVar15) && (0 < *(int *)((long)puVar19 + 0x254))) {
                    lVar49 = 0;
                    do {
                      if (iVar4 == *(int *)((long)puVar19 + lVar49 * 4 + 600)) {
                        if ((uVar20 & 1L << ((byte)lVar49 & 0x3f)) != 0) {
                          lVar30 = plVar52[4];
                          lVar49 = *(long *)(*plVar52 + 0x10);
                          plVar28 = plVar52 + (long)(iVar55 + 1) * 7;
                          goto LAB_0047e520;
                        }
                        break;
                      }
                      lVar49 = lVar49 + 1;
                    } while (*(int *)((long)puVar19 + 0x254) != lVar49);
                  }
                  iVar55 = iVar55 + -1;
                  plVar52 = plVar52 + 7;
                } while (iVar55 != -1);
              }
            }
          }
        }
      }
LAB_0047d6c0:
      bVar10 = *pbVar6;
      cVar12 = (char)param_2[2];
      puVar19 = (undefined8 *)(lVar18 + param_2[4]);
      goto LAB_0047cca0;
    }
    if (bVar10 != 0x33) {
      cVar12 = (char)param_2[2];
      if (bVar10 != 0xab) goto LAB_0047cca0;
      if (cVar12 != ',') goto LAB_0047ccd0;
      if (*(int **)(pbVar6 + 0x20) == (int *)0x0) goto LAB_0047cca0;
      iVar15 = **(int **)(pbVar6 + 0x20);
      lVar45 = *plVar5;
      lVar38 = sqlite3FindFunction(lVar45,*(undefined8 *)(pbVar6 + 8),iVar15,1);
      if ((lVar38 == 0) || (uVar51 = *(uint *)(lVar38 + 4), (uVar51 & 4) == 0)) goto LAB_0047ce12;
      local_41 = 0;
      local_44 = **(undefined2 **)(lVar38 + 8);
      bVar10 = (byte)local_44;
      local_42 = *(byte *)(*(undefined2 **)(lVar38 + 8) + 1);
      lVar38 = *(long *)(pbVar6 + 0x20);
      bVar34 = (byte)((ushort)local_44 >> 8);
      if (2 < iVar15) {
        if (**(char **)(lVar38 + 0x38) == 't') {
          pbVar23 = *(byte **)(*(char **)(lVar38 + 0x38) + 8);
          bVar36 = *pbVar23;
          if (bVar36 == 0) goto LAB_0047ce12;
          if (pbVar23[1] == 0) {
            if (bVar10 == bVar36) goto LAB_0047ce12;
            if (bVar34 != bVar36) goto LAB_0047d7a8;
          }
        }
        goto LAB_0047e9b7;
      }
      bVar36 = 0;
LAB_0047d7a8:
      pcVar40 = *(char **)(lVar38 + 8);
      while( true ) {
        if (pcVar40 == (char *)0x0) {
                    /* WARNING: Does not return */
          pcVar9 = (code *)invalidInstructionException();
          (*pcVar9)();
        }
        if ((pcVar40[5] & 0x10U) == 0) break;
        pcVar40 = *(char **)(pcVar40 + 0x10);
      }
      pcVar46 = *(char **)(lVar38 + 0x20);
      cVar12 = *pcVar40;
      if (cVar12 == -0x65) {
        if ((*(byte *)(lVar45 + 0x32) & 0x80) != 0) goto LAB_0047ce12;
        iVar15 = (int)*(short *)(pcVar40 + 0x30);
        lVar38 = sqlite3VdbeGetBoundValue_constprop_0(plVar5[0x25],iVar15);
        if (lVar38 == 0) {
          uVar51 = *(uint *)(plVar5[2] + 0x11c);
          uVar14 = uVar51 | 0x80000000;
          if (iVar15 < 0x20) {
            uVar14 = uVar51 | 1 << (iVar15 - 1U & 0x1f);
          }
          *(uint *)(plVar5[2] + 0x11c) = uVar14;
          goto LAB_0047e9b7;
        }
        uVar53 = *(ushort *)(lVar38 + 8);
        if (aType_70[uVar53 & 0x3f] == '\x03') {
          if (((~(uint)uVar53 & 0x202) == 0) && (*(char *)(lVar38 + 10) == '\x01')) {
            pbVar23 = *(byte **)(lVar38 + 0x10);
          }
          else {
            if ((uVar53 & 1) != 0) goto LAB_0047e985;
            pbVar23 = (byte *)valueToText(lVar38,1);
          }
          uVar14 = *(uint *)(plVar5[2] + 0x11c);
          uVar17 = uVar14 | 1 << (iVar15 - 1U & 0x1f);
          if (0x1f < iVar15) {
            uVar17 = uVar14 | 0x80000000;
          }
          *(uint *)(plVar5[2] + 0x11c) = uVar17;
          if (pbVar23 != (byte *)0x0) {
            bVar11 = *pbVar23;
            if (bVar11 != 0) goto LAB_0047d81a;
LAB_0047ea45:
            sqlite3ValueFree_part_0(lVar38);
            goto LAB_0047ce12;
          }
        }
        else {
LAB_0047e985:
          uVar51 = *(uint *)(plVar5[2] + 0x11c);
          uVar14 = uVar51 | 0x80000000;
          if (iVar15 < 0x20) {
            uVar14 = uVar51 | 1 << (iVar15 - 1U & 0x1f);
          }
          *(uint *)(plVar5[2] + 0x11c) = uVar14;
        }
        sqlite3ValueFree_part_0(lVar38);
LAB_0047e9b7:
        bVar10 = *pbVar6;
        cVar12 = (char)param_2[2];
        goto LAB_0047cca0;
      }
      if (cVar12 == 't') {
        pbVar23 = *(byte **)(pcVar40 + 8);
        if (pbVar23 != (byte *)0x0) {
          bVar11 = *pbVar23;
          lVar38 = 0;
          if (bVar11 != 0) {
LAB_0047d81a:
            lVar49 = 0;
            iVar15 = 0;
            do {
              iVar39 = iVar15;
              if (((bVar10 == bVar11) || (bVar34 == bVar11)) || (local_42 == bVar11)) break;
              iVar39 = iVar15 + 1;
              if (bVar36 == bVar11) {
                lVar49 = (long)iVar39;
                bVar11 = 0;
                if (pbVar23[lVar49] == 0) break;
                iVar39 = iVar15 + 2;
              }
              lVar49 = (long)iVar39;
              bVar11 = pbVar23[lVar49];
              iVar15 = iVar39;
            } while (bVar11 != 0);
            if (((iVar39 != 0) && (pbVar23[lVar49 + -1] != 0xff)) &&
               ((1 < iVar39 || (*pbVar23 != bVar36)))) {
              bVar57 = false;
              if (bVar11 == bVar10) {
                bVar57 = pbVar23[lVar49 + 1] == 0;
              }
              local_68 = pbVar23;
              sVar29 = strlen((char *)pbVar23);
              local_60 = (uint)sVar29 & 0x3fffffff;
              lVar30 = sqlite3ExprAlloc(lVar45,0x74,&local_68);
              if (lVar30 == 0) {
                if (cVar12 == -0x65) {
LAB_0047ecf6:
                  plVar44 = (long *)plVar5[2];
                  uVar14 = *(uint *)((long)plVar44 + 0x11c) | 0x80000000;
                  if (*(short *)(pcVar40 + 0x30) < 0x20) {
                    uVar14 = *(uint *)((long)plVar44 + 0x11c) |
                             1 << ((int)*(short *)(pcVar40 + 0x30) - 1U & 0x1f);
                  }
                  *(uint *)((long)plVar44 + 0x11c) = uVar14;
                  if ((bVar57) && (*(char *)(*(long *)(pcVar40 + 8) + 1) != '\0')) {
                    if (*(char *)((long)plVar5 + 0x1f) == '\0') {
                      iVar15 = (int)plVar5[7] + 1;
                      *(int *)(plVar5 + 7) = iVar15;
                    }
                    else {
                      bVar34 = *(char *)((long)plVar5 + 0x1f) - 1;
                      *(byte *)((long)plVar5 + 0x1f) = bVar34;
                      iVar15 = *(int *)((long)plVar5 + (ulong)bVar34 * 4 + 200);
                    }
                    sqlite3ExprCodeTarget(plVar5,pcVar40,iVar15);
                    if (*(char *)(*plVar44 + 99) == '\0') {
                      puVar33 = (undefined1 *)
                                ((long)((int)plVar44[0x13] + -1) * 0x18 + plVar44[0x12]);
                    }
                    else {
                      puVar33 = &dummy_68;
                    }
                    *(undefined4 *)(puVar33 + 0xc) = 0;
                    if (iVar15 != 0) {
                      sqlite3ReleaseTempReg_part_0(plVar5,iVar15);
                    }
                  }
                  if (lVar38 != 0) {
                    sqlite3ValueFree_part_0(lVar38);
                  }
                  lVar45 = *(long *)(*(long *)(pbVar6 + 0x20) + 0x20);
                  if (lVar30 != 0) goto LAB_0047d9fc;
                  lVar49 = 0;
                }
                else if (lVar38 == 0) {
                  lVar45 = *(long *)(*(long *)(pbVar6 + 0x20) + 0x20);
                  lVar49 = 0;
                }
                else {
                  lVar49 = 0;
                  sqlite3ValueFree_part_0(lVar38);
                  lVar45 = *(long *)(*(long *)(pbVar6 + 0x20) + 0x20);
                }
              }
              else {
                pcVar56 = *(char **)(lVar30 + 8);
                pcVar56[lVar49] = '\0';
                if (iVar39 < 1) {
                  uVar20 = 0;
                }
                else {
                  uVar20 = 1;
                  iVar15 = 0;
                  while( true ) {
                    cVar13 = pcVar56[iVar15];
                    if ((int)cVar13 == (uint)bVar36) {
                      iVar15 = iVar15 + 1;
                      cVar13 = pcVar56[iVar15];
                    }
                    iVar15 = iVar15 + 1;
                    pcVar56[uVar20 - 1] = cVar13;
                    if (iVar39 <= iVar15) break;
                    uVar20 = uVar20 + 1;
                  }
                }
                iVar15 = (int)uVar20;
                pcVar56[iVar15] = '\0';
                if (*pcVar46 != -0x5a) {
LAB_0047d967:
                  iVar39 = sqlite3AtoF(pcVar56,&local_68,uVar20,1);
                  if ((iVar39 < 1) && (((int)uVar20 != 1 || (*pcVar56 != '-')))) {
                    pcVar46 = pcVar56 + (long)iVar15 + -1;
                    cVar13 = *pcVar46;
                    *pcVar46 = cVar13 + '\x01';
                    iVar15 = sqlite3AtoF(pcVar56,&local_68);
                    *pcVar46 = cVar13;
                    if (iVar15 < 1) goto LAB_0047d9d5;
                  }
                  sqlite3ExprDeleteNN(lVar45,lVar30);
                  if (lVar38 != 0) goto LAB_0047ea45;
                  goto LAB_0047ce12;
                }
                cVar13 = sqlite3ExprAffinity(pcVar46);
                uVar20 = uVar20 & 0xffffffff;
                if ((cVar13 != 'B') ||
                   ((((pcVar46[7] & 3U) == 0 && (*(long *)(pcVar46 + 0x40) != 0)) &&
                    (*(char *)(*(long *)(pcVar46 + 0x40) + 0x3f) == '\x01')))) goto LAB_0047d967;
LAB_0047d9d5:
                if (cVar12 == -0x65) goto LAB_0047ecf6;
                if (lVar38 == 0) {
                  lVar45 = *(long *)(*(long *)(pbVar6 + 0x20) + 0x20);
                }
                else {
                  sqlite3ValueFree_part_0(lVar38);
                  lVar45 = *(long *)(*(long *)(pbVar6 + 0x20) + 0x20);
                }
LAB_0047d9fc:
                lVar49 = exprDup(lVar26,lVar30,0);
              }
              if ((uVar51 & 8) == 0) {
                if (*(char *)(*plVar5 + 99) == '\0') {
                  *(ushort *)((long)puVar19 + 0x12) = *(ushort *)((long)puVar19 + 0x12) | 0x400;
                  pbVar23 = *(byte **)(lVar30 + 8);
                  bVar34 = *pbVar23;
                  if (bVar34 != 0) {
                    lVar38 = 0;
                    do {
                      uVar47 = sqlite3UpperToLower[bVar34];
                      *pbVar23 = ~(sqlite3CtypeMap[bVar34] & 0x20) & bVar34;
                      *(undefined1 *)(*(long *)(lVar49 + 8) + lVar38) = uVar47;
                      lVar38 = lVar38 + 1;
                      pbVar23 = (byte *)(*(long *)(lVar30 + 8) + lVar38);
                      bVar34 = *pbVar23;
                    } while (bVar34 != 0);
                  }
                }
                if (*(char *)(lVar26 + 99) == '\0') {
                  pcVar40 = *(char **)(lVar49 + 8);
                  if (pcVar40 == (char *)0x0) {
                    pbVar23 = &DAT_ffffffffffffffff;
                    bVar34 = DAT_ffffffffffffffff;
                  }
                  else {
                    sVar29 = strlen(pcVar40);
                    pbVar23 = (byte *)(pcVar40 + ((ulong)((uint)sVar29 & 0x3fffffff) - 1));
                    bVar34 = *pbVar23;
                  }
                  bVar57 = (bool)(bVar57 & bVar34 != 0x40);
                  *pbVar23 = sqlite3UpperToLower[bVar34] + 1;
                }
                pcVar40 = "NOCASE";
              }
              else {
                if (*(char *)(lVar26 + 99) == '\0') {
                  pcVar40 = *(char **)(lVar49 + 8);
                  if (pcVar40 == (char *)0x0) {
                    pbVar23 = &DAT_ffffffffffffffff;
                    bVar34 = DAT_ffffffffffffffff;
                  }
                  else {
                    sVar29 = strlen(pcVar40);
                    pbVar23 = (byte *)(pcVar40 + ((ulong)((uint)sVar29 & 0x3fffffff) - 1));
                    bVar34 = *pbVar23;
                  }
                  *pbVar23 = bVar34 + 1;
                }
                pcVar40 = "BINARY";
              }
              if (lVar45 == 0) {
                uVar24 = sqlite3ExprAddCollateString(plVar5,0,pcVar40);
                lVar45 = sqlite3PExpr(plVar5,0x39,uVar24,lVar30);
                if (lVar45 == 0) {
                  lVar45 = 0;
                }
                else {
                  *(uint *)(lVar45 + 4) = *(uint *)(lVar45 + 4) | *(uint *)(pbVar6 + 4) & 1;
                  *(undefined4 *)(lVar45 + 0x34) = *(undefined4 *)(pbVar6 + 0x34);
                }
                iVar15 = whereClauseInsert(param_2,lVar45,0x103);
                exprAnalyze(param_1,param_2,iVar15);
                uVar24 = 0;
              }
              else {
                uVar24 = exprDup(lVar26,lVar45,0,0);
                uVar24 = sqlite3ExprAddCollateString(plVar5,uVar24,pcVar40);
                lVar38 = sqlite3PExpr(plVar5,0x39,uVar24,lVar30);
                if (lVar38 == 0) {
                  lVar38 = 0;
                }
                else {
                  *(uint *)(lVar38 + 4) = *(uint *)(lVar38 + 4) | *(uint *)(pbVar6 + 4) & 1;
                  *(undefined4 *)(lVar38 + 0x34) = *(undefined4 *)(pbVar6 + 0x34);
                }
                iVar15 = whereClauseInsert(param_2,lVar38,0x103);
                exprAnalyze(param_1,param_2,iVar15);
                uVar24 = exprDup(lVar26,lVar45,0,0);
              }
              uVar24 = sqlite3ExprAddCollateString(plVar5,uVar24,pcVar40);
              lVar45 = sqlite3PExpr(plVar5,0x38,uVar24,lVar49);
              if (lVar45 != 0) {
                *(uint *)(lVar45 + 4) = *(uint *)(lVar45 + 4) | *(uint *)(pbVar6 + 4) & 1;
                *(undefined4 *)(lVar45 + 0x34) = *(undefined4 *)(pbVar6 + 0x34);
              }
              iVar39 = whereClauseInsert(param_2,lVar45,0x103);
              exprAnalyze(param_1,param_2,iVar39);
              lVar45 = param_2[4];
              puVar19 = (undefined8 *)(lVar45 + lVar18);
              bVar10 = *pbVar6;
              if (!bVar57) goto LAB_0047db68;
              uVar2 = *(undefined2 *)(puVar19 + 2);
              *(int *)(lVar45 + 0x18 + (long)iVar15 * 0x38) = param_3;
              *(undefined2 *)(lVar45 + 0x10 + (long)iVar15 * 0x38) = uVar2;
              cVar12 = *(char *)((long)puVar19 + 0x16);
              *(int *)(lVar45 + 0x18 + (long)iVar39 * 0x38) = param_3;
              *(undefined2 *)(lVar45 + 0x10 + (long)iVar39 * 0x38) = uVar2;
              *(char *)((long)puVar19 + 0x16) = cVar12 + '\x02';
              cVar12 = (char)param_2[2];
              goto LAB_0047cca0;
            }
            if (lVar38 != 0) goto LAB_0047ea45;
          }
        }
        goto LAB_0047e9b7;
      }
      goto LAB_0047ce12;
    }
    pcVar40 = *(char **)(pbVar6 + 0x10);
    if (((*pcVar40 == -0x5a) && (-1 < *(short *)(pcVar40 + 0x30))) && ((uVar51 & 1) == 0)) {
      puVar33 = (undefined1 *)sqlite3DbMallocRawNN(lVar26,0x48);
      if (puVar33 != (undefined1 *)0x0) {
        *puVar33 = 0x78;
        *(undefined1 (*) [16])(puVar33 + 0x31) = (undefined1  [16])0x0;
        *(undefined1 (*) [16])(puVar33 + 0x21) = (undefined1  [16])0x0;
        *(undefined8 *)(puVar33 + 0x40) = 0;
        *(undefined2 *)(puVar33 + 0x32) = 0xffff;
        *(undefined4 *)(puVar33 + 0x28) = 1;
        *(undefined1 (*) [16])(puVar33 + 1) = (undefined1  [16])0x0;
        *(undefined1 (*) [16])(puVar33 + 0x11) = (undefined1  [16])0x0;
      }
      uVar24 = exprDup(lVar26,pcVar40,0,0);
      uVar24 = sqlite3PExpr(plVar5,0x36,uVar24,puVar33);
      iVar15 = whereClauseInsert(param_2,uVar24,0x83);
      bVar10 = *pbVar6;
      if (iVar15 != 0) {
        lVar45 = (long)iVar15 * 0x38 + param_2[4];
        puVar19 = (undefined8 *)(param_2[4] + lVar18);
        *(undefined4 *)(lVar45 + 0x1c) = *(undefined4 *)(pcVar40 + 0x2c);
        sVar48 = *(short *)(pcVar40 + 0x30);
        *(undefined8 *)(lVar45 + 0x28) = 0;
        *(int *)(lVar45 + 0x20) = (int)sVar48;
        uVar2 = *(undefined2 *)(puVar19 + 2);
        *(undefined2 *)(lVar45 + 0x14) = 4;
        *(undefined2 *)(lVar45 + 0x10) = uVar2;
        uVar24 = puVar19[6];
        *(int *)(lVar45 + 0x18) = param_3;
        *(ushort *)((long)puVar19 + 0x12) = *(ushort *)((long)puVar19 + 0x12) | 8;
        *(char *)((long)puVar19 + 0x16) = *(char *)((long)puVar19 + 0x16) + '\x01';
        *(undefined8 *)(lVar45 + 0x30) = uVar24;
        cVar12 = (char)param_2[2];
        goto LAB_0047cca0;
      }
LAB_0047db68:
      cVar12 = (char)param_2[2];
      goto LAB_0047cca0;
    }
    if ((char)param_2[2] != ',') goto LAB_0047ccd0;
LAB_0047d2be:
    pcVar46 = *(char **)(pbVar6 + 0x18);
    if (*pcVar40 != -0x5a) {
      if ((((pcVar46 == (char *)0x0) || (*pcVar46 != -0x5a)) || (*(long *)(pcVar46 + 0x40) == 0)) ||
         (*(char *)(*(long *)(pcVar46 + 0x40) + 0x3f) != '\x01')) goto LAB_0047ccd0;
      uVar51 = 0;
LAB_0047d2fd:
      uVar47 = 0x46;
      goto LAB_0047d303;
    }
    lVar45 = *(long *)(pcVar40 + 0x40);
    bVar10 = 0x33;
    if (lVar45 == 0) {
      uVar51 = 0;
      if (pcVar46 == (char *)0x0) goto LAB_0047ccd0;
LAB_0047e32d:
      pcVar56 = pcVar46;
      uVar14 = uVar51;
      if (*pcVar46 == -0x5a) {
LAB_0047e352:
        pcVar56 = pcVar46;
        uVar14 = uVar51;
        if ((*(long *)(pcVar46 + 0x40) != 0) &&
           (*(char *)(*(long *)(pcVar46 + 0x40) + 0x3f) == '\x01')) {
          if (bVar10 == 0x34) {
            uVar47 = 0x44;
            goto LAB_0047d303;
          }
          uVar47 = 0x45;
          if (bVar10 == 0xaa) goto LAB_0047d303;
          goto LAB_0047d2fd;
        }
      }
    }
    else {
LAB_0047e31e:
      uVar51 = (uint)(*(char *)(lVar45 + 0x3f) == '\x01');
      pcVar56 = pcVar46;
      uVar14 = uVar51;
      if (pcVar46 != (char *)0x0) goto LAB_0047e32d;
    }
    uVar51 = uVar14 - 1;
    uVar47 = 0x44;
    pcVar46 = pcVar40;
    if (bVar10 != 0x34) {
LAB_0047e341:
      uVar47 = 0x46;
      pcVar46 = pcVar40;
      if (bVar10 == 0xaa) {
LAB_0047e2fa:
        uVar47 = 0x45;
        pcVar46 = pcVar40;
      }
    }
    pcVar40 = pcVar56;
    if (uVar14 != 0) {
LAB_0047d303:
      pcVar56 = pcVar40;
      if (pcVar40 == (char *)0x0) goto LAB_0047d351;
      while (uVar20 = sqlite3WhereExprUsageNN(plVar1,pcVar56), pcVar46 != (char *)0x0) {
        uVar21 = sqlite3WhereExprUsageNN(plVar1,pcVar46);
        pcVar40 = pcVar46;
        if ((uVar21 & uVar20) == 0) break;
        while( true ) {
          pcVar46 = pcVar56;
          if (uVar51 == 0) goto LAB_0047ccd0;
          uVar51 = 0;
          pcVar56 = pcVar40;
          if (pcVar40 != (char *)0x0) break;
LAB_0047d351:
          if (pcVar46 != (char *)0x0) {
            sqlite3WhereExprUsageNN(plVar1,pcVar46);
          }
          uVar24 = 0;
          uVar20 = 0;
          pcVar56 = pcVar40;
LAB_0047d367:
          lVar45 = sqlite3PExpr(plVar5,0x2e,0,uVar24);
          if ((lVar45 != 0) && ((pbVar6[4] & 1) != 0)) {
            uVar16 = *(undefined4 *)(pbVar6 + 0x34);
            *(uint *)(lVar45 + 4) = *(uint *)(lVar45 + 4) | 1;
            *(undefined4 *)(lVar45 + 0x34) = uVar16;
          }
          iVar15 = whereClauseInsert(param_2,lVar45,3);
          lVar45 = (long)iVar15 * 0x38 + param_2[4];
          lVar38 = param_2[4] + lVar18;
          *(undefined4 *)(lVar45 + 0x1c) = *(undefined4 *)(pcVar46 + 0x2c);
          sVar48 = *(short *)(pcVar46 + 0x30);
          *(undefined1 *)(lVar45 + 0x17) = uVar47;
          *(int *)(lVar45 + 0x20) = (int)sVar48;
          *(undefined2 *)(lVar45 + 0x14) = 0x40;
          uVar2 = *(undefined2 *)(lVar38 + 0x10);
          *(ulong *)(lVar45 + 0x28) = uVar20;
          *(int *)(lVar45 + 0x18) = param_3;
          *(undefined2 *)(lVar45 + 0x10) = uVar2;
          *(ushort *)(lVar38 + 0x12) = *(ushort *)(lVar38 + 0x12) | 8;
          *(char *)(lVar38 + 0x16) = *(char *)(lVar38 + 0x16) + '\x01';
          *(undefined8 *)(lVar45 + 0x30) = *(undefined8 *)(lVar38 + 0x30);
          pcVar40 = pcVar46;
        }
      }
      uVar24 = exprDup(lVar26,pcVar56,0,0);
      goto LAB_0047d367;
    }
LAB_0047ccd0:
    lVar18 = lVar18 + param_2[4];
LAB_0047ccde:
    *(ulong *)(lVar18 + 0x28) = *(ulong *)(lVar18 + 0x28) | local_c0;
  }
LAB_0047cce7:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_0047eb15:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
  while( true ) {
    *(ushort *)((long)plVar52 + 0x12) = uVar53;
    plVar52 = plVar52 + 7;
    if (plVar52 == plVar28) break;
LAB_0047e520:
    if (iVar4 == *(int *)((long)plVar52 + 0x1c)) {
      if ((int)lVar30 != (int)plVar52[4]) goto LAB_0047e677;
      lVar35 = *plVar52;
      if ((int)lVar30 == -2) {
        lVar41 = *(long *)(lVar35 + 0x10);
        if ((lVar41 == 0) || (lVar49 == 0)) {
          if (lVar49 != lVar41) goto LAB_0047e677;
        }
        else {
          iVar15 = sqlite3ExprCompare_part_0(plVar44,lVar41,lVar49);
          if (iVar15 != 0) goto LAB_0047e677;
          lVar35 = *plVar52;
        }
      }
      cVar12 = sqlite3ExprAffinity(*(undefined8 *)(lVar35 + 0x18));
      cVar13 = sqlite3ExprAffinity(*(undefined8 *)(lVar35 + 0x10));
      if ((cVar12 != '\0') && (cVar13 != cVar12)) goto LAB_0047e677;
      uVar53 = *(ushort *)((long)plVar52 + 0x12) | 0x40;
    }
    else {
      uVar53 = *(ushort *)((long)plVar52 + 0x12) & 0xffbf;
    }
  }
  if ((int)*(uint *)((long)plVar27 + 0x14) < 1) {
    lVar49 = 0;
    lVar30 = sqlite3PExpr(plVar44,0x31,0,0);
    if (lVar30 == 0) goto LAB_0047d6c0;
  }
  else {
    plVar52 = (long *)plVar27[4];
    lVar30 = 0;
    lVar49 = 0;
    plVar27 = plVar52 + (ulong)*(uint *)((long)plVar27 + 0x14) * 7;
    do {
      if ((*(byte *)((long)plVar52 + 0x12) & 0x40) != 0) {
        uVar24 = 0;
        if (*(long *)(*plVar52 + 0x18) != 0) {
          uVar24 = exprDup(lVar38,*(long *)(*plVar52 + 0x18),0,0);
        }
        lVar49 = sqlite3ExprListAppend(*puVar19,lVar49,uVar24);
        lVar30 = *(long *)(*plVar52 + 0x10);
      }
      plVar52 = plVar52 + 7;
    } while (plVar52 != plVar27);
    uVar24 = 0;
    if (lVar30 != 0) {
      uVar24 = exprDup(lVar38,lVar30,0,0);
    }
    lVar30 = sqlite3PExpr(plVar44,0x31,uVar24,0);
    if (lVar30 == 0) {
      if (lVar49 != 0) {
        exprListDeleteNN(lVar38,lVar49);
      }
      goto LAB_0047d6c0;
    }
  }
  *(uint *)(lVar30 + 4) = *(uint *)(lVar30 + 4) | *(uint *)(lVar45 + 4) & 1;
  uVar16 = *(undefined4 *)(lVar45 + 0x34);
  *(long *)(lVar30 + 0x20) = lVar49;
  *(undefined4 *)(lVar30 + 0x34) = uVar16;
  iVar15 = whereClauseInsert(param_2,lVar30,3);
  exprAnalyze(param_1,param_2,iVar15);
  lVar45 = (long)iVar15 * 0x38 + param_2[4];
  lVar38 = param_2[4] + lVar18;
  uVar2 = *(undefined2 *)(lVar38 + 0x10);
  *(int *)(lVar45 + 0x18) = param_3;
  *(undefined2 *)(lVar45 + 0x10) = uVar2;
  pcVar40 = (char *)(lVar38 + 0x16);
  *pcVar40 = *pcVar40 + '\x01';
  goto LAB_0047d6c0;
LAB_0047e677:
  if (iVar39 == 1) goto LAB_0047d6c0;
  iVar39 = 1;
  iVar15 = iVar4;
  goto LAB_0047e480;
LAB_0047e400:
  iVar15 = iVar15 + 1;
  ppuVar43 = ppuVar43 + 2;
  if (iVar15 == 4) goto LAB_0047e21d;
  goto LAB_0047e3b8;
}

