
char resolveExprStep(long param_1,byte *param_2)

{
  uint *puVar1;
  undefined1 uVar2;
  undefined2 uVar3;
  uint uVar4;
  uint uVar5;
  undefined4 uVar6;
  undefined8 uVar7;
  long *plVar8;
  bool bVar9;
  int iVar10;
  byte bVar11;
  short sVar12;
  undefined4 uVar13;
  int iVar14;
  uint uVar15;
  int iVar16;
  size_t sVar17;
  long lVar18;
  ulong uVar19;
  undefined8 *puVar20;
  long *plVar21;
  long lVar22;
  int iVar23;
  byte *pbVar24;
  char **ppcVar25;
  int *piVar26;
  long *plVar27;
  char *pcVar28;
  char *pcVar29;
  uint *puVar30;
  char **ppcVar31;
  byte *pbVar32;
  long *plVar33;
  int *piVar34;
  int iVar35;
  byte *pbVar36;
  long lVar37;
  byte *pbVar38;
  char cVar39;
  int *piVar40;
  long lVar41;
  byte *pbVar42;
  uint uVar43;
  long *plVar44;
  long *plVar45;
  int *piVar46;
  bool bVar47;
  long lVar48;
  long in_FS_OFFSET;
  bool bVar49;
  bool bVar50;
  byte bVar51;
  long *local_1d8;
  ulong local_1c8;
  long *local_1b0;
  int local_168;
  bool local_162;
  long local_158;
  long lStack_150;
  undefined1 local_148 [16];
  undefined1 local_138 [16];
  undefined1 local_128 [16];
  undefined8 local_118;
  long *local_110;
  char *local_108;
  undefined8 local_100;
  undefined4 local_f8 [2];
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined4 local_e0;
  undefined5 *local_d8;
  undefined8 local_d0;
  undefined4 local_c8;
  char *local_c0;
  undefined8 local_b8;
  undefined4 local_b0;
  char *local_a8;
  undefined8 local_a0;
  undefined4 local_98;
  char *local_90;
  undefined8 local_88;
  undefined4 local_80;
  undefined5 *local_78;
  undefined8 local_70;
  undefined4 local_68;
  undefined4 *local_60;
  undefined8 local_58;
  undefined8 local_50;
  long local_40;
  
  bVar51 = 0;
  plVar27 = *(long **)(param_1 + 0x28);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  plVar45 = (long *)*plVar27;
  bVar11 = *param_2;
  if (bVar11 < 0x4c) {
    if (0x13 < bVar11) {
      switch(bVar11) {
      case 0x14:
      case 0x31:
        goto switchD_00449bd4_caseD_14;
      case 0x2d:
        goto switchD_00449bd4_caseD_2d;
      case 0x30:
      case 0x34:
      case 0x35:
      case 0x36:
      case 0x37:
      case 0x38:
      case 0x39:
        goto switchD_00449bd4_caseD_30;
      case 0x32:
      case 0x33:
        ppcVar31 = &local_108;
        iVar23 = 0;
        plVar21 = plVar27;
        ppcVar25 = ppcVar31;
        do {
          plVar33 = plVar21 + 4;
          plVar21 = (long *)plVar21[3];
          iVar23 = iVar23 + 1;
          *(int *)ppcVar25 = (int)*plVar33;
          if (plVar21 == (long *)0x0) break;
          ppcVar25 = (char **)((long)ppcVar25 + 4);
        } while (iVar23 != 8);
        lVar18 = 0;
        if (*(long *)(param_2 + 0x10) != 0) {
          walkExpr(param_1);
          lVar18 = *(long *)(param_2 + 0x10);
        }
        iVar23 = sqlite3ExprCanBeNull(lVar18);
        if ((iVar23 == 0) && (*(byte *)((long)plVar45 + 0x10c) < 2)) {
          pcVar28 = "false";
          uVar43 = *(uint *)(param_2 + 4) | 0x20000000;
          if (*param_2 == 0x33) {
            pcVar28 = "true";
            uVar43 = *(uint *)(param_2 + 4) | 0x10000000;
          }
          *(uint *)(param_2 + 4) = uVar43;
          *(char **)(param_2 + 8) = pcVar28;
          *param_2 = 0xa9;
          iVar23 = 0;
          do {
            uVar13 = *(undefined4 *)ppcVar31;
            iVar23 = iVar23 + 1;
            ppcVar31 = (char **)((long)ppcVar31 + 4);
            *(undefined4 *)(plVar27 + 4) = uVar13;
            plVar27 = (long *)plVar27[3];
            if (plVar27 == (long *)0x0) break;
          } while (iVar23 != 8);
          if (lVar18 != 0) {
            sqlite3ExprDeleteNN(*plVar45);
          }
          param_2[0x10] = 0;
          param_2[0x11] = 0;
          param_2[0x12] = 0;
          param_2[0x13] = 0;
          param_2[0x14] = 0;
          param_2[0x15] = 0;
          param_2[0x16] = 0;
          param_2[0x17] = 0;
        }
        goto LAB_00449d8d;
      case 0x3b:
        bVar9 = false;
        pbVar42 = (byte *)0x0;
        pbVar24 = (byte *)0x0;
        bVar50 = true;
        pbVar32 = *(byte **)(param_2 + 8);
        lVar18 = *plVar45;
        local_162 = true;
        param_2[0x2c] = 0xff;
        param_2[0x2d] = 0xff;
        param_2[0x2e] = 0xff;
        param_2[0x2f] = 0xff;
        local_1b0 = (long *)0x0;
        goto LAB_0044a2b9;
      case 0x4b:
        uVar7 = *(undefined8 *)(plVar27[1] + 0x28);
        uVar13 = *(undefined4 *)(plVar27[1] + 0x48);
        param_2[0] = 0xa6;
        param_2[1] = 0x44;
        *(short *)(param_2 + 0x30) = *(short *)(param_2 + 0x30) + -1;
        *(undefined8 *)(param_2 + 0x40) = uVar7;
        *(undefined4 *)(param_2 + 0x2c) = uVar13;
      }
    }
  }
  else {
    switch(bVar11) {
    case 0x89:
switchD_00449bd4_caseD_14:
      if ((param_2[5] & 8) != 0) {
        lVar18 = plVar27[4];
        uVar43 = *(uint *)(plVar27 + 5);
        if ((uVar43 & 0x2e) == 0) {
          sqlite3WalkSelect(param_1,*(undefined8 *)(param_2 + 0x20));
        }
        else {
          pcVar28 = "index expressions";
          if ((((uVar43 & 0x20) == 0) && (pcVar28 = "CHECK constraints", (uVar43 & 4) == 0)) &&
             (pcVar28 = "generated columns", (uVar43 & 8) == 0)) {
            pcVar28 = "partial index WHERE clauses";
          }
          sqlite3ErrorMsg(plVar45,"%s prohibited in %s","subqueries",pcVar28);
          *param_2 = 0x78;
        }
        if ((int)plVar27[4] != (int)lVar18) {
          *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x20;
          *(uint *)(plVar27 + 5) = *(uint *)(plVar27 + 5) | 0x40;
        }
      }
      break;
    case 0x8c:
      lVar18 = *(long *)(param_2 + 0x10);
      uVar43 = *(uint *)(plVar27 + 5);
      if ((uVar43 & 0x28) != 0) {
        pcVar28 = "index expressions";
        if ((((uVar43 & 0x20) == 0) && (pcVar28 = "CHECK constraints", (uVar43 & 4) == 0)) &&
           (pcVar28 = "generated columns", (uVar43 & 8) == 0)) {
          pcVar28 = "partial index WHERE clauses";
        }
        sqlite3ErrorMsg(plVar45,"%s prohibited in %s","the \".\" operator",pcVar28);
      }
      pcVar28 = *(char **)(param_2 + 0x18);
      pbVar42 = *(byte **)(lVar18 + 8);
      if (*pcVar28 == ';') {
        pbVar32 = *(byte **)(pcVar28 + 8);
        if (*(byte *)((long)plVar45 + 0x10c) < 2) {
          local_162 = pbVar42 == (byte *)0x0;
          bVar50 = true;
          lVar18 = *plVar45;
          bVar9 = !local_162;
          pbVar24 = (byte *)0x0;
          param_2[0x2c] = 0xff;
          param_2[0x2d] = 0xff;
          param_2[0x2e] = 0xff;
          param_2[0x2f] = 0xff;
          local_1b0 = (long *)0x0;
          goto LAB_0044a2b9;
        }
        local_1b0 = (long *)plVar45[0x31];
        if (local_1b0 == (long *)0x0) {
          local_162 = pbVar42 == (byte *)0x0;
          bVar50 = true;
          lVar18 = *plVar45;
          bVar9 = !local_162;
          pbVar24 = (byte *)0x0;
          param_2[0x2c] = 0xff;
          param_2[0x2d] = 0xff;
          param_2[0x2e] = 0xff;
          param_2[0x2f] = 0xff;
          local_1b0 = (long *)0x0;
          goto LAB_0044a2b9;
        }
        pbVar24 = (byte *)0x0;
LAB_0044a1d8:
        plVar21 = local_1b0;
        do {
          if ((char *)*plVar21 == pcVar28) {
            *plVar21 = (long)param_2;
            break;
          }
          plVar21 = (long *)plVar21[3];
        } while (plVar21 != (long *)0x0);
        do {
          pbVar36 = pbVar42;
          if (*local_1b0 == lVar18) {
            *local_1b0 = (long)(param_2 + 0x40);
            break;
          }
          local_1b0 = (long *)local_1b0[3];
        } while (local_1b0 != (long *)0x0);
      }
      else {
        lVar18 = *(long *)(pcVar28 + 0x10);
        pcVar28 = *(char **)(pcVar28 + 0x18);
        pbVar36 = *(byte **)(lVar18 + 8);
        pbVar32 = *(byte **)(pcVar28 + 8);
        pbVar24 = pbVar42;
        if (1 < *(byte *)((long)plVar45 + 0x10c)) {
          local_1b0 = (long *)plVar45[0x31];
          pbVar42 = pbVar36;
          if (local_1b0 != (long *)0x0) goto LAB_0044a1d8;
        }
      }
      pbVar42 = pbVar36;
      local_162 = pbVar42 == (byte *)0x0;
      lVar18 = *plVar45;
      bVar9 = !local_162;
      param_2[0x2c] = 0xff;
      param_2[0x2d] = 0xff;
      param_2[0x2e] = 0xff;
      param_2[0x2f] = 0xff;
      if (pbVar24 == (byte *)0x0) {
        bVar50 = true;
        local_1b0 = (long *)0x0;
      }
      else if ((*(uint *)(plVar27 + 5) & 6) == 0) {
        iVar23 = *(int *)(lVar18 + 0x28);
        iVar16 = 0;
        if (0 < iVar23) {
          plVar21 = *(long **)(lVar18 + 0x20);
LAB_0044a26e:
          lVar37 = 0;
          do {
            bVar11 = *(byte *)(*plVar21 + lVar37);
            if (bVar11 == pbVar24[lVar37]) {
              if (bVar11 == 0) {
                local_1b0 = (long *)plVar21[3];
                goto LAB_0044a2ab;
              }
            }
            else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[pbVar24[lVar37]])
            goto LAB_0044acfc;
            lVar37 = lVar37 + 1;
          } while( true );
        }
        local_1b0 = (long *)0x0;
LAB_0044a2ab:
        if (iVar23 == iVar16) {
LAB_0044ad16:
          pbVar38 = &DAT_004b709e;
          pbVar36 = pbVar24;
          do {
            bVar11 = *pbVar38;
            if (bVar11 == *pbVar36) {
              if (bVar11 == 0) goto code_r0x0044ad65;
            }
            else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar36]) break;
            pbVar38 = pbVar38 + 1;
            pbVar36 = pbVar36 + 1;
          } while( true );
        }
        bVar50 = false;
      }
      else {
        bVar50 = true;
        pbVar24 = (byte *)0x0;
        local_1b0 = (long *)0x0;
      }
LAB_0044a2b9:
      piVar26 = (int *)0x0;
      local_168 = 0;
      iVar23 = 0;
      local_1d8 = plVar27;
LAB_0044a33c:
      piVar34 = (int *)local_1d8[1];
      if (piVar34 != (int *)0x0) {
        if (0 < *piVar34) {
          piVar46 = piVar34 + 2;
          iVar16 = 0;
          piVar34 = piVar34 + (long)*piVar34 * 0x1c + 2;
LAB_0044a370:
          lVar37 = *(long *)(piVar46 + 10);
          plVar21 = *(long **)(piVar46 + 8);
          if (lVar37 == 0) goto LAB_0044a3a1;
          do {
            piVar40 = piVar46;
LAB_0044a38b:
            if ((*(byte *)(lVar37 + 5) & 8) != 0) {
              piVar46 = *(int **)(lVar37 + 0x20);
              iVar35 = *piVar46;
              if (iVar35 < 1) {
                bVar47 = local_162;
              }
              else {
                lVar37 = 0;
                iVar10 = 0;
                do {
                  if ((*(byte *)((long)piVar46 + (long)(int)lVar37 * 0x18 + 0x19) & 3) == 2) {
                    iVar14 = sqlite3MatchEName_part_0_isra_0
                                       (*(undefined8 *)(piVar46 + lVar37 * 6 + 4),pbVar32,pbVar42,
                                        pbVar24);
                    if (iVar14 != 0) {
                      iVar16 = iVar16 + 1;
                      iVar23 = 2;
                      *(short *)(param_2 + 0x30) = (short)lVar37;
                      piVar26 = piVar40;
                      iVar10 = iVar14;
                    }
                  }
                  lVar37 = lVar37 + 1;
                } while (lVar37 != iVar35);
                bVar47 = (bool)((byte)iVar10 & 1 | local_162);
              }
              if (bVar47 == false) {
                if ((pbVar24 != (byte *)0x0) && (local_1b0 != (long *)plVar21[0xc])) {
                  piVar46 = piVar40 + 0x1c;
                  if (piVar34 != piVar46) goto code_r0x0044a9c7;
                  goto LAB_0044a862;
                }
                goto LAB_0044a3e5;
              }
              goto LAB_0044a850;
            }
            piVar46 = piVar40;
LAB_0044a3a1:
            piVar40 = piVar46;
            if (pbVar24 == (byte *)0x0) goto LAB_0044a3e0;
LAB_0044a3a6:
            lVar37 = plVar21[0xc];
            piVar40 = piVar46;
            while( true ) {
              if ((long *)lVar37 == local_1b0) goto LAB_0044a3e0;
              piVar46 = piVar40 + 0x1c;
              if (piVar34 == piVar46) goto LAB_0044a862;
              lVar37 = *(long *)(piVar40 + 0x26);
              plVar21 = *(long **)(piVar40 + 0x24);
              if (lVar37 != 0) break;
              lVar37 = plVar21[0xc];
              piVar40 = piVar46;
            }
          } while( true );
        }
        bVar49 = true;
        iVar16 = 0;
        bVar47 = bVar50;
        goto LAB_0044a86f;
      }
      if (bVar50) goto LAB_0044a9f8;
      if (iVar23 == 1) {
        uVar43 = *(uint *)(local_1d8 + 5);
        goto LAB_0044a303;
      }
      goto LAB_0044ad88;
    case 0x9b:
      uVar43 = *(uint *)(plVar27 + 5);
      if ((uVar43 & 0x2e) != 0) {
        pcVar28 = "index expressions";
        if ((((uVar43 & 0x20) == 0) && (pcVar28 = "CHECK constraints", (uVar43 & 4) == 0)) &&
           (pcVar28 = "generated columns", (uVar43 & 8) == 0)) {
          pcVar28 = "partial index WHERE clauses";
        }
        sqlite3ErrorMsg(plVar45,"%s prohibited in %s","parameters",pcVar28);
        *param_2 = 0x78;
      }
      break;
    case 0xaa:
switchD_00449bd4_caseD_2d:
      pcVar28 = *(char **)(param_2 + 0x18);
      while (pcVar28 != (char *)0x0) {
        if ((*(uint *)(pcVar28 + 4) & 0x41000) == 0) {
          if ((*pcVar28 == ';') || (*pcVar28 == -0x57)) {
            iVar23 = resolveExprStep(param_1,pcVar28);
            if (iVar23 == 2) goto LAB_00449c6a;
            if (*pcVar28 == -0x57) {
              bVar11 = *param_2;
              *param_2 = 0xae;
              param_2[2] = bVar11;
              cVar39 = '\0';
              goto LAB_00449c1b;
            }
          }
          break;
        }
        if ((*(uint *)(pcVar28 + 4) & 0x40000) == 0) {
          pcVar28 = *(char **)(pcVar28 + 0x10);
        }
        else {
          pcVar28 = *(char **)(*(long *)(pcVar28 + 0x20) + 8);
        }
      }
switchD_00449bd4_caseD_30:
      if (*(char *)(*plVar45 + 99) == '\0') {
        pcVar28 = *(char **)(param_2 + 0x10);
        cVar39 = *pcVar28;
        if (cVar39 == -0x51) {
          cVar39 = pcVar28[2];
        }
        if (cVar39 == -0x50) {
LAB_0044a5be:
          iVar23 = **(int **)(pcVar28 + 0x20);
        }
        else {
          iVar23 = 1;
          if (cVar39 == -0x77) {
            pcVar28 = *(char **)(pcVar28 + 0x20);
            goto LAB_0044a5be;
          }
        }
        if (*param_2 == 0x30) {
          pcVar28 = *(char **)(*(long *)(param_2 + 0x20) + 8);
          cVar39 = *pcVar28;
          if (cVar39 == -0x51) {
            cVar39 = pcVar28[2];
          }
          if (cVar39 == -0x50) {
LAB_0044b6b8:
            iVar16 = **(int **)(pcVar28 + 0x20);
          }
          else {
            iVar16 = 1;
            if (cVar39 == -0x77) {
              pcVar28 = *(char **)(pcVar28 + 0x20);
              goto LAB_0044b6b8;
            }
          }
          if (iVar23 == iVar16) {
            pcVar28 = *(char **)(*(long *)(param_2 + 0x20) + 0x20);
            cVar39 = *pcVar28;
            goto joined_r0x0044a714;
          }
        }
        else {
          pcVar28 = *(char **)(param_2 + 0x18);
          cVar39 = *pcVar28;
joined_r0x0044a714:
          if (cVar39 == -0x51) {
            cVar39 = pcVar28[2];
          }
          if (cVar39 == -0x50) {
            iVar16 = **(int **)(pcVar28 + 0x20);
          }
          else {
            iVar16 = 1;
            if (cVar39 == -0x77) {
              iVar16 = **(int **)(*(long *)(pcVar28 + 0x20) + 0x20);
            }
          }
          if (iVar16 == iVar23) break;
        }
        sqlite3ErrorMsg(plVar45,"row value misused");
      }
      break;
    case 0xab:
      puVar30 = *(uint **)(param_2 + 0x20);
      uVar43 = 0;
      if (puVar30 != (uint *)0x0) {
        uVar43 = *puVar30;
      }
      lVar18 = *plVar45;
      uVar4 = *(uint *)(plVar27 + 5);
      uVar2 = *(undefined1 *)(lVar18 + 0x60);
      plVar21 = (long *)0x0;
      if ((param_2[7] & 1) != 0) {
        plVar21 = *(long **)(param_2 + 0x40);
        if ((char)(*(long **)(param_2 + 0x40))[4] == -0x5b) {
          plVar21 = (long *)0x0;
        }
      }
      pcVar28 = *(char **)(param_2 + 8);
      if (pcVar28 == (char *)0x0) {
        local_1c8 = 0;
      }
      else {
        sVar17 = strlen(pcVar28);
        local_1c8 = sVar17 & 0x3fffffff;
      }
      lVar18 = sqlite3FindFunction(lVar18,pcVar28,uVar43,uVar2,0);
      if (lVar18 == 0) {
        lVar18 = sqlite3FindFunction(*plVar45,pcVar28,0xfffffffe,uVar2,0);
        if (lVar18 == 0) {
          if (1 < *(byte *)((long)plVar45 + 0x10c)) goto LAB_0044b5e3;
          if (*(char *)(*plVar45 + 0xc5) != '\0') goto LAB_0044bc32;
LAB_0044bc5d:
          lVar18 = 0;
          sqlite3ErrorMsg(plVar45,"no such function: %.*s",local_1c8,pcVar28);
          *(int *)((long)plVar27 + 0x24) = *(int *)((long)plVar27 + 0x24) + 1;
LAB_0044b5ea:
          if ((puVar30 == (uint *)0x0) || (uVar19 = (ulong)*puVar30, (int)*puVar30 < 1))
          goto LAB_00449d8d;
          uVar43 = 0;
LAB_00449f87:
          puVar30 = puVar30 + 2;
          puVar1 = puVar30 + uVar19 * 6;
          do {
            if ((*(long *)puVar30 != 0) && (iVar23 = walkExpr(param_1), iVar23 != 0)) break;
            puVar30 = puVar30 + 6;
          } while (puVar30 != puVar1);
LAB_00449fc0:
          if (uVar43 == 0) goto LAB_00449d8d;
        }
        else {
          if (*(byte *)((long)plVar45 + 0x10c) < 2) {
            if ((*(long *)(lVar18 + 0x28) == 0) && (plVar21 != (long *)0x0)) {
              pcVar29 = "%.*s() may not be used as a window function";
            }
            else {
              pcVar29 = "wrong number of arguments to function %.*s()";
            }
LAB_0044ba5e:
            sqlite3ErrorMsg(plVar45,pcVar29,local_1c8,pcVar28);
            *(int *)((long)plVar27 + 0x24) = *(int *)((long)plVar27 + 0x24) + 1;
            goto LAB_0044b5ea;
          }
LAB_0044b5e3:
          if ((param_2[7] & 1) == 0) goto LAB_0044b5ea;
LAB_0044b585:
          if ((puVar30 != (uint *)0x0) && (uVar43 = *puVar30, 0 < (int)uVar43)) goto LAB_0044b439;
        }
        if (plVar21 != (long *)0x0) goto LAB_00449fd2;
LAB_0044b891:
        *param_2 = 0xa7;
        param_2[2] = 0;
        if (((param_2[7] & 1) != 0) && (*(long *)(*(long *)(param_2 + 0x40) + 0x48) != 0)) {
          walkExpr(param_1);
        }
        plVar21 = plVar27;
        do {
          lStack_150 = plVar21[1];
          local_118 = 0;
          local_148 = (undefined1  [16])0x0;
          local_138 = ZEXT816(0x4078d0) << 0x40;
          local_158 = *plVar45;
          local_128._8_8_ = selectRefLeave;
          local_128._0_8_ = selectRefEnter;
          piVar26 = *(int **)(param_2 + 0x20);
          local_110 = &local_158;
          if ((piVar26 != (int *)0x0) && (iVar23 = *piVar26, 0 < iVar23)) {
            plVar33 = (long *)(piVar26 + 2);
            do {
              if ((*plVar33 != 0) && (iVar16 = walkExpr(local_138), iVar16 != 0)) break;
              plVar33 = plVar33 + 3;
            } while (plVar33 != (long *)(piVar26 + (ulong)(iVar23 - 1) * 6 + 8));
          }
          if (((param_2[7] & 1) != 0) && (*(long *)(*(long *)(param_2 + 0x40) + 0x48) != 0)) {
            walkExpr(local_138);
          }
          if (local_148._8_8_ != 0) {
            sqlite3DbFreeNN(*plVar45);
          }
          if (((local_118 & 0x100000000) != 0) || (local_118._4_2_ == 0)) {
            if (lVar18 != 0) {
              *(uint *)(plVar21 + 5) =
                   (*(uint *)(lVar18 + 4) ^ 0x8000000) & 0x8001000 | *(uint *)(plVar21 + 5) | 0x10;
            }
            break;
          }
          param_2[2] = param_2[2] + 1;
          plVar21 = (long *)plVar21[3];
        } while (plVar21 != (long *)0x0);
        uVar43 = *(uint *)(plVar27 + 5);
      }
      else {
        lVar37 = *(long *)(lVar18 + 0x20);
        if ((*(byte *)(lVar18 + 5) & 4) == 0) {
LAB_00449ee4:
          pcVar29 = *(char **)(lVar18 + 0x38);
        }
        else {
          *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x40000;
          if (uVar43 == 2) {
            if (**(char **)(puVar30 + 8) == -0x68) {
              pcVar29 = *(char **)(*(char **)(puVar30 + 8) + 8);
              if (pcVar29 == (char *)0x0) {
                uVar43 = 0;
              }
              else {
                sVar17 = strlen(pcVar29);
                uVar43 = (uint)sVar17 & 0x3fffffff;
              }
              sqlite3AtoF(pcVar29,local_138,uVar43,1);
              if (1.0 < (double)local_138._0_8_) goto LAB_0044c0f5;
              *(int *)(param_2 + 0x2c) = (int)((double)local_138._0_8_ * 134217728.0);
              if (-1 < (int)((double)local_138._0_8_ * 134217728.0)) goto LAB_00449ee4;
            }
            else {
LAB_0044c0f5:
              param_2[0x2c] = 0xff;
              param_2[0x2d] = 0xff;
              param_2[0x2e] = 0xff;
              param_2[0x2f] = 0xff;
            }
            sqlite3ErrorMsg(plVar45,
                            "second argument to likelihood() must be a constant between 0.0 and 1.0"
                           );
            *(int *)((long)plVar27 + 0x24) = *(int *)((long)plVar27 + 0x24) + 1;
            goto LAB_00449ee4;
          }
          pcVar29 = *(char **)(lVar18 + 0x38);
          uVar13 = 0x7800000;
          if (*pcVar29 == 'u') {
            uVar13 = 0x800000;
          }
          *(undefined4 *)(param_2 + 0x2c) = uVar13;
        }
        iVar23 = sqlite3AuthCheck(plVar45,0x1f,0,pcVar29,0);
        if (iVar23 != 0) {
          if (iVar23 == 1) {
            sqlite3ErrorMsg(plVar45,"not authorized to use function: %s",
                            *(undefined8 *)(lVar18 + 0x38));
            *(int *)((long)plVar27 + 0x24) = *(int *)((long)plVar27 + 0x24) + 1;
          }
          *param_2 = 0x78;
          goto LAB_00449d8d;
        }
        uVar43 = *(uint *)(lVar18 + 4);
        uVar15 = *(uint *)(plVar27 + 5);
        if ((uVar43 & 0x2800) == 0) {
LAB_00449f1e:
          if ((uVar15 & 0x2a) != 0) {
            pcVar29 = "index expressions";
            if ((((uVar15 & 0x20) == 0) && (pcVar29 = "CHECK constraints", (uVar15 & 4) == 0)) &&
               (pcVar29 = "generated columns", (uVar15 & 8) == 0)) {
              pcVar29 = "partial index WHERE clauses";
            }
            sqlite3ErrorMsg(plVar45,"%s prohibited in %s","non-deterministic functions",pcVar29);
            uVar43 = *(uint *)(lVar18 + 4);
          }
        }
        else {
          uVar5 = *(uint *)(param_2 + 4);
          *(uint *)(param_2 + 4) = uVar5 | 0x80000;
          if ((uVar43 & 0x800) == 0) goto LAB_00449f1e;
          param_2[2] = (byte)uVar15 & 0x2e;
          if ((uVar15 & 0x40000) != 0) {
            *(uint *)(param_2 + 4) = uVar5 | 0x40080000;
          }
        }
        bVar11 = *(byte *)((long)plVar45 + 0x10c);
        if ((((uVar43 & 0x40000) != 0) && (*(char *)((long)plVar45 + 0x1e) == '\0')) &&
           ((*(byte *)(*plVar45 + 0x2c) & 0x20) == 0)) {
          lVar18 = 0;
          if (1 < bVar11) goto LAB_00449f60;
          if (lVar37 != 0) {
            lVar18 = 0;
            bVar9 = true;
            goto LAB_0044b3ca;
          }
          lVar18 = 0;
          if (*(char *)(*plVar45 + 0xc5) == '\0') goto LAB_0044bc5d;
LAB_0044bc32:
          if ((param_2[7] & 1) != 0) {
            pcVar29 = "FILTER may not be used with non-aggregate %.*s()";
            goto LAB_0044ba5e;
          }
          goto LAB_0044b5ea;
        }
        if ((uVar43 & 0x280000) != 0) {
          if ((bVar11 < 2) &&
             ((((param_2[7] & 0x40) == 0 ||
               (((uVar43 & 0x80000) == 0 && ((*(byte *)(*plVar45 + 0x30) & 0x80) != 0)))) ||
              (sqlite3ErrorMsg(plVar45,"unsafe use of %s()",*(undefined8 *)(lVar18 + 0x38)),
              *(byte *)((long)plVar45 + 0x10c) < 2)))) goto LAB_0044b3ab;
LAB_00449f60:
          if ((param_2[7] & 1) != 0) goto LAB_0044b585;
          uVar43 = (uint)(lVar37 != 0);
          if ((puVar30 != (uint *)0x0) && (uVar19 = (ulong)*puVar30, 0 < (int)*puVar30))
          goto LAB_00449f87;
          goto LAB_00449fc0;
        }
        if (1 < bVar11) goto LAB_00449f60;
LAB_0044b3ab:
        if ((*(long *)(lVar18 + 0x28) != 0) || (plVar21 == (long *)0x0)) {
          bVar9 = false;
          if (lVar37 == 0) goto LAB_0044bc32;
LAB_0044b3ca:
          uVar15 = *(uint *)(plVar27 + 5);
          uVar43 = uVar15 & 1;
          if (uVar43 == 0) {
            if (((*(uint *)(lVar18 + 4) & 0x10000) != 0) ||
               (pcVar29 = "aggregate", plVar21 != (long *)0x0)) {
LAB_0044bb00:
              pcVar29 = "window";
            }
            sqlite3ErrorMsg(plVar45,"misuse of %s function %.*s()",pcVar29,local_1c8,pcVar28);
            *(int *)((long)plVar27 + 0x24) = *(int *)((long)plVar27 + 0x24) + 1;
            if ((puVar30 == (uint *)0x0) || (uVar19 = (ulong)*puVar30, (int)*puVar30 < 1))
            goto LAB_00449d8d;
            uVar43 = 0;
            goto LAB_00449f87;
          }
          if ((*(uint *)(lVar18 + 4) & 0x10000) != 0) {
            if (plVar21 == (long *)0x0) goto LAB_0044bb00;
LAB_0044b3f9:
            if ((uVar15 & 0x4000) == 0) goto LAB_0044bb00;
            if ((bVar9) && (*(char *)(*plVar45 + 0xc5) == '\0')) goto LAB_0044b6e1;
LAB_0044b41b:
            *(uint *)(plVar27 + 5) = uVar15 & 0xffffbfff;
            goto joined_r0x0044b429;
          }
          if (plVar21 != (long *)0x0) goto LAB_0044b3f9;
          if ((bVar9) && (*(char *)(*plVar45 + 0xc5) == '\0')) {
LAB_0044b6e1:
            sqlite3ErrorMsg(plVar45,"no such function: %.*s",local_1c8,pcVar28);
            *(int *)((long)plVar27 + 0x24) = *(int *)((long)plVar27 + 0x24) + 1;
            uVar15 = *(uint *)(plVar27 + 5);
            if (plVar21 != (long *)0x0) goto LAB_0044b41b;
          }
          *(uint *)(plVar27 + 5) = uVar15 & 0xffffbffe;
          if ((puVar30 != (uint *)0x0) && (uVar19 = (ulong)*puVar30, 0 < (int)*puVar30))
          goto LAB_00449f87;
          goto LAB_0044b891;
        }
        sqlite3ErrorMsg(plVar45,"%.*s() may not be used as a window function",local_1c8,pcVar28);
        *(int *)((long)plVar27 + 0x24) = *(int *)((long)plVar27 + 0x24) + 1;
        if (lVar37 == 0) goto LAB_0044b5ea;
        *(uint *)(plVar27 + 5) = *(uint *)(plVar27 + 5) & 0xffffbfff;
joined_r0x0044b429:
        if ((puVar30 != (uint *)0x0) && (uVar43 = *puVar30, 0 < (int)uVar43)) {
LAB_0044b439:
          uVar19 = (ulong)uVar43;
          uVar43 = 1;
          goto LAB_00449f87;
        }
LAB_00449fd2:
        lVar37 = plVar27[6];
        if (*(byte *)((long)plVar45 + 0x10c) < 2) {
          lVar48 = *plVar21;
          if (lVar37 == 0) {
            if ((lVar48 == 0) || ((char)plVar21[4] != '\0')) {
              plVar33 = (long *)0x0;
              goto LAB_0044a009;
            }
LAB_0044bf2d:
            sqlite3ErrorMsg(plVar45,"no such window: %s",lVar48);
            lVar48 = *plVar45;
          }
          else {
            plVar33 = *(long **)(lVar37 + 0x78);
            if ((lVar48 != 0) && ((char)plVar21[4] == '\0')) {
              if (plVar33 != (long *)0x0) {
LAB_0044c000:
                lVar41 = 0;
                do {
                  bVar11 = *(byte *)(*plVar33 + lVar41);
                  if (bVar11 == *(byte *)(lVar48 + lVar41)) {
                    if (bVar11 == 0) {
                      lVar22 = sqlite3ExprListDup(*plVar45,plVar33[2],0);
                      lVar48 = plVar33[3];
                      lVar41 = *plVar45;
                      plVar21[2] = lVar22;
                      lVar41 = sqlite3ExprListDup(lVar41,lVar48,0);
                      lVar48 = plVar33[5];
                      plVar21[3] = lVar41;
                      lVar41 = 0;
                      if (lVar48 != 0) {
                        lVar41 = exprDup(*plVar45,lVar48,0,0);
                      }
                      plVar21[5] = lVar41;
                      lVar48 = 0;
                      if (plVar33[6] != 0) {
                        lVar48 = exprDup(*plVar45,plVar33[6],0,0);
                      }
                      plVar21[6] = lVar48;
                      lVar48 = plVar33[4];
                      *(undefined1 *)((long)plVar21 + 0x22) = *(undefined1 *)((long)plVar33 + 0x22);
                      cVar39 = (char)plVar33[4];
                      *(short *)(plVar21 + 4) = (short)lVar48;
                      *(undefined1 *)((long)plVar21 + 0x24) = *(undefined1 *)((long)plVar33 + 0x24);
                      goto LAB_0044a01d;
                    }
                  }
                  else if (sqlite3UpperToLower[bVar11] !=
                           sqlite3UpperToLower[*(byte *)(lVar48 + lVar41)]) goto LAB_0044bf20;
                  lVar41 = lVar41 + 1;
                } while( true );
              }
              goto LAB_0044bf2d;
            }
LAB_0044a009:
            sqlite3WindowChain(plVar45,plVar21,plVar33);
            cVar39 = (char)plVar21[4];
LAB_0044a01d:
            if (((cVar39 == 'Y') && ((plVar21[5] != 0 || (plVar21[6] != 0)))) &&
               (((int *)plVar21[3] == (int *)0x0 || (*(int *)plVar21[3] != 1)))) {
              sqlite3ErrorMsg(plVar45,
                              "RANGE with offset PRECEDING/FOLLOWING requires one ORDER BY expression"
                             );
              lVar48 = *plVar45;
            }
            else {
              lVar48 = *plVar45;
              if ((*(byte *)(lVar18 + 6) & 1) != 0) {
                if (plVar21[9] == 0) {
                  iVar23 = 0;
                  local_f8[1] = 0;
                  local_50 = 0;
                  puVar20 = &uStack_f0;
                  for (lVar41 = 0x15; lVar41 != 0; lVar41 = lVar41 + -1) {
                    *puVar20 = 0;
                    puVar20 = puVar20 + (ulong)bVar51 * -2 + 1;
                  }
                  uStack_f0._0_4_ = 0x4bf718;
                  uStack_f0._4_4_ = 0;
                  local_108 = "row_number";
                  local_e8 = 0x5a00000059;
                  local_d0 = 0x5a00000059;
                  local_c0 = "percent_rank";
                  local_100 = 0x5a0000004c;
                  local_b8 = 0x550000005c;
                  local_a8 = "cume_dist";
                  local_70 = 0x5a0000004c;
                  local_a0 = 0x560000005c;
                  local_90 = "ntile";
                  local_58 = 0x5a0000004c;
                  ppcVar31 = &local_108;
                  local_88 = 0x550000004c;
                  local_78 = &leadName;
                  local_f8[0] = 0x55;
                  local_e0 = 0x55;
                  local_d8 = &rankName;
                  local_c8 = 0x55;
                  local_b0 = 0x5a;
                  local_98 = 0x5a;
                  local_80 = 0x5a;
                  local_68 = 0x5a;
                  local_60 = &lagName;
                  local_50 = CONCAT44(local_50._4_4_,0x55);
                  do {
                    if (*(char **)(lVar18 + 0x38) == *ppcVar31) {
                      if (plVar21[5] != 0) {
                        sqlite3ExprDeleteNN(lVar48);
                      }
                      if (plVar21[6] != 0) {
                        sqlite3ExprDeleteNN(lVar48);
                      }
                      lVar41 = (long)iVar23;
                      *(undefined1 *)((long)plVar21 + 0x24) = 0;
                      *(undefined1 (*) [16])(plVar21 + 5) = (undefined1  [16])0x0;
                      *(char *)(plVar21 + 4) = (char)local_f8[lVar41 * 6 + -2];
                      uVar13 = local_f8[lVar41 * 6 + -1];
                      uVar6 = local_f8[lVar41 * 6];
                      *(char *)((long)plVar21 + 0x21) = (char)uVar13;
                      *(char *)((long)plVar21 + 0x22) = (char)uVar6;
                      if ((char)uVar13 == 'V') {
                        local_138._8_4_ = 1;
                        local_138._0_8_ = "1";
                        lVar48 = sqlite3ExprAlloc(lVar48,0x9a,local_138,0);
                        plVar21[5] = lVar48;
                        lVar48 = *plVar45;
                      }
                      else {
                        lVar48 = *plVar45;
                      }
                      break;
                    }
                    iVar23 = iVar23 + 1;
                    ppcVar31 = ppcVar31 + 3;
                  } while (iVar23 != 8);
                }
                else {
                  sqlite3ErrorMsg(plVar45,
                                  "FILTER clause may only be used with aggregate window functions");
                  lVar48 = *plVar45;
                }
              }
            }
            plVar21[10] = lVar18;
          }
          if (*(char *)(lVar48 + 99) != '\0') break;
        }
        piVar26 = (int *)plVar21[2];
        if ((piVar26 != (int *)0x0) && (iVar23 = *piVar26, 0 < iVar23)) {
          plVar45 = (long *)(piVar26 + 2);
          do {
            if ((*plVar45 != 0) && (iVar16 = walkExpr(param_1), iVar16 != 0)) break;
            plVar45 = plVar45 + 3;
          } while (plVar45 != (long *)(piVar26 + (ulong)(iVar23 - 1) * 6 + 8));
        }
        piVar26 = (int *)plVar21[3];
        if ((piVar26 != (int *)0x0) && (iVar23 = *piVar26, 0 < iVar23)) {
          plVar45 = (long *)(piVar26 + 2);
          do {
            if ((*plVar45 != 0) && (iVar16 = walkExpr(param_1), iVar16 != 0)) break;
            plVar45 = plVar45 + 3;
          } while (plVar45 != (long *)(piVar26 + (ulong)(iVar23 - 1) * 6 + 8));
        }
        if (plVar21[9] != 0) {
          walkExpr(param_1);
        }
        sqlite3WindowLink(lVar37,plVar21);
        uVar43 = *(uint *)(plVar27 + 5) | 0x8000;
      }
      *(uint *)(plVar27 + 5) = uVar43 | uVar4 & 0x4001;
      goto LAB_00449d8d;
    }
  }
  if ((int)plVar45[6] == 0) {
    cVar39 = (*(char *)(*plVar45 + 99) != '\0') * '\x02';
    goto LAB_00449c1b;
  }
  goto LAB_00449c6a;
LAB_0044bf20:
  plVar33 = (long *)plVar33[8];
  if (plVar33 == (long *)0x0) goto LAB_0044bf2d;
  goto LAB_0044c000;
LAB_0044acfc:
  iVar16 = iVar16 + 1;
  plVar21 = plVar21 + 4;
  if (iVar16 == iVar23) goto code_r0x0044ad0d;
  goto LAB_0044a26e;
code_r0x0044ad0d:
  local_1b0 = (long *)0x0;
  goto LAB_0044ad16;
code_r0x0044ad65:
  pbVar24 = (byte *)**(undefined8 **)(lVar18 + 0x20);
  local_1b0 = (long *)(*(undefined8 **)(lVar18 + 0x20))[3];
  bVar50 = pbVar24 == (byte *)0x0;
  goto LAB_0044a2b9;
code_r0x0044a9c7:
  lVar37 = *(long *)(piVar40 + 0x26);
  plVar21 = *(long **)(piVar40 + 0x24);
  piVar40 = piVar46;
  if (lVar37 == 0) goto LAB_0044a3a6;
  goto LAB_0044a38b;
LAB_0044a3e0:
  if (pbVar42 != (byte *)0x0) {
LAB_0044a3e5:
    lVar37 = *(long *)(piVar40 + 6);
    lVar48 = lVar37;
    if (lVar37 == 0) {
      lVar48 = *plVar21;
    }
    lVar41 = 0;
    do {
      bVar11 = *(byte *)(lVar48 + lVar41);
      if (bVar11 == pbVar42[lVar41]) {
        if (bVar11 == 0) goto code_r0x0044a425;
      }
      else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[pbVar42[lVar41]])
      goto LAB_0044a850;
      lVar41 = lVar41 + 1;
    } while( true );
  }
LAB_0044a43c:
  if ((pbVar32 == (byte *)0x0) || (bVar11 = *pbVar32, bVar11 == 0)) {
    cVar39 = '\0';
  }
  else {
    cVar39 = '\0';
    pbVar36 = pbVar32;
    do {
      pbVar36 = pbVar36 + 1;
      cVar39 = cVar39 + sqlite3UpperToLower[bVar11];
      bVar11 = *pbVar36;
    } while (bVar11 != 0);
  }
  if (*(short *)((long)plVar21 + 0x36) < 1) {
LAB_0044a595:
    if (iVar16 == 0) {
      if ((*(byte *)((long)plVar21 + 0x31) & 2) == 0) {
        iVar23 = iVar23 + 1;
        piVar26 = piVar40;
      }
    }
    goto LAB_0044a850;
  }
  plVar33 = (long *)plVar21[1];
  iVar35 = 0;
  while (*(char *)((long)plVar33 + 0xb) != cVar39) {
joined_r0x0044a57f:
    plVar33 = plVar33 + 2;
    iVar35 = iVar35 + 1;
    if (*(short *)((long)plVar21 + 0x36) == iVar35) {
      goto LAB_0044a595;
    }
  }
  lVar37 = 0;
  while( true ) {
    bVar11 = *(byte *)(*plVar33 + lVar37);
    if (bVar11 == pbVar32[lVar37]) break;
    if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[pbVar32[lVar37]])
    goto joined_r0x0044a57f;
LAB_0044a4cb:
    lVar37 = lVar37 + 1;
  }
  if (bVar11 != 0) goto LAB_0044a4cb;
  if (iVar16 != 1) {
    iVar16 = iVar16 + 1;
    if (*(short *)((long)plVar21 + 0x34) == iVar35) {
      iVar35 = -1;
    }
    *(short *)(param_2 + 0x30) = (short)iVar35;
    piVar26 = piVar40;
    goto LAB_0044a595;
  }
  if ((*(byte *)(piVar40 + 0xf) & 4) != 0) goto joined_r0x0044a57f;
  plVar8 = *(long **)(piVar40 + 0x14);
  if (plVar8 == (long *)0x0) goto LAB_0044a824;
  if ((int)plVar8[1] < 1) {
    iVar16 = -1;
    if (iVar35 != *(short *)((long)plVar21 + 0x34)) {
      iVar16 = iVar35;
    }
    *(short *)(param_2 + 0x30) = (short)iVar16;
    goto LAB_0044a842;
  }
  plVar44 = (long *)*plVar8;
  plVar8 = plVar44 + (long)(int)plVar8[1] * 2;
LAB_0044a530:
  lVar37 = 0;
  do {
    bVar11 = *(byte *)(*plVar44 + lVar37);
    if (bVar11 == pbVar32[lVar37]) {
      if (bVar11 == 0) goto joined_r0x0044a57f;
    }
    else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[pbVar32[lVar37]]) goto LAB_0044a810;
    lVar37 = lVar37 + 1;
  } while( true );
code_r0x0044a425:
  if (((1 < *(byte *)((long)plVar45 + 0x10c)) && (lVar37 != 0)) &&
     (puVar20 = (undefined8 *)plVar45[0x31], puVar20 != (undefined8 *)0x0)) {
    while (param_2 + 0x40 != (byte *)*puVar20) {
      puVar20 = (undefined8 *)puVar20[3];
      if (puVar20 == (undefined8 *)0x0) goto LAB_0044a43c;
    }
    *puVar20 = 0;
  }
  goto LAB_0044a43c;
LAB_0044a810:
  plVar44 = plVar44 + 2;
  if (plVar44 == plVar8) goto LAB_0044a824;
  goto LAB_0044a530;
LAB_0044a824:
  iVar16 = -1;
  if (*(short *)((long)plVar21 + 0x34) != iVar35) {
    iVar16 = iVar35;
  }
  *(short *)(param_2 + 0x30) = (short)iVar16;
LAB_0044a842:
  iVar16 = 2;
  piVar26 = piVar40;
LAB_0044a850:
  piVar46 = piVar40 + 0x1c;
  if (piVar46 == piVar34) goto LAB_0044a862;
  goto LAB_0044a370;
LAB_0044a862:
  bVar49 = iVar16 == 0;
  bVar47 = (bool)(bVar50 & bVar49);
LAB_0044a86f:
  if (piVar26 == (int *)0x0) {
    if (bVar47) goto LAB_0044a9f8;
    if ((iVar23 != 1) || (!bVar49)) goto LAB_0044af87;
    uVar43 = *(uint *)(local_1d8 + 5);
    goto LAB_0044a312;
  }
  *(int *)(param_2 + 0x2c) = piVar26[0x10];
  lVar37 = *(long *)(piVar26 + 8);
  *(long *)(param_2 + 0x40) = lVar37;
  if ((*(byte *)(piVar26 + 0xf) & 8) != 0) {
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x100000;
  }
  local_1b0 = *(long **)(lVar37 + 0x60);
  if (bVar47) {
LAB_0044a9f8:
    plVar21 = (long *)plVar45[0x15];
    if (plVar21 == (long *)0x0) {
      uVar43 = *(uint *)(local_1d8 + 5);
      if (((uVar43 & 0x200) != 0) && (bVar9)) {
        lVar37 = local_1d8[2];
        goto joined_r0x0044af01;
      }
    }
    else {
      cVar39 = *(char *)((long)plVar45 + 0xc4);
      if (*(char *)((long)plVar45 + 0xc5) == '\0') {
        if ((cVar39 != '\x7f') && (bVar9)) {
          pbVar38 = &DAT_004b75a0;
          pbVar36 = pbVar42;
          do {
            bVar11 = *pbVar38;
            if (bVar11 == *pbVar36) {
              if (bVar11 == 0) goto code_r0x0044ae42;
            }
            else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar36]) break;
            pbVar38 = pbVar38 + 1;
            pbVar36 = pbVar36 + 1;
          } while( true );
        }
        if ((cVar39 != '~') && (bVar9)) {
          pbVar38 = &DAT_004b759c;
          pbVar36 = pbVar42;
          do {
            bVar11 = *pbVar38;
            if (bVar11 == *pbVar36) {
              if (bVar11 == 0) goto code_r0x0044aec6;
            }
            else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar36]) {
              uVar43 = *(uint *)(local_1d8 + 5);
              goto LAB_0044b327;
            }
            pbVar38 = pbVar38 + 1;
            pbVar36 = pbVar36 + 1;
          } while( true );
        }
        uVar43 = *(uint *)(local_1d8 + 5);
      }
      else {
        uVar43 = *(uint *)(local_1d8 + 5);
        if ((uVar43 & 0x400) != 0) {
          if (pbVar42 != (byte *)0x0) {
            lVar37 = 0;
            do {
              bVar11 = pbVar42[lVar37];
              if (bVar11 == *(byte *)(*plVar21 + lVar37)) {
                if (bVar11 == 0) goto code_r0x0044aa87;
              }
              else if (sqlite3UpperToLower[bVar11] !=
                       sqlite3UpperToLower[*(byte *)(*plVar21 + lVar37)]) goto LAB_0044b327;
              lVar37 = lVar37 + 1;
            } while( true );
          }
          *(uint *)(param_2 + 0x2c) = (uint)(cVar39 != '\x7f');
          goto LAB_0044ab00;
        }
      }
      if (((uVar43 & 0x200) != 0) && (bVar9)) goto LAB_0044b121;
    }
    goto LAB_0044af5a;
  }
  if ((iVar23 == 1) && (bVar49)) {
    uVar43 = *(uint *)(local_1d8 + 5);
    goto LAB_0044a308;
  }
LAB_0044af87:
  if (iVar16 != 0) {
    if ((local_162 != false) && (bVar49)) goto LAB_0044afb7;
    pcVar28 = "ambiguous column name";
    if (iVar16 != 1) goto LAB_0044b4d2;
    uVar3 = *(undefined2 *)(param_2 + 0x30);
    bVar11 = piVar26 != (int *)0x0 & (byte)~(byte)((ushort)uVar3 >> 8) >> 7;
    goto LAB_0044b07b;
  }
LAB_0044ad88:
  uVar43 = *(uint *)(local_1d8 + 5);
  goto LAB_0044a31a;
code_r0x0044ae42:
  param_2[0x2c] = 1;
  param_2[0x2d] = 0;
  param_2[0x2e] = 0;
  param_2[0x2f] = 0;
  uVar43 = *(uint *)(local_1d8 + 5);
  goto joined_r0x0044ae55;
code_r0x0044aec6:
  uVar43 = *(uint *)(local_1d8 + 5);
  param_2[0x2c] = 0;
  param_2[0x2d] = 0;
  param_2[0x2e] = 0;
  param_2[0x2f] = 0;
  if ((uVar43 & 0x200) == 0) goto LAB_0044ab00;
  goto LAB_0044aa9e;
code_r0x0044aa87:
  *(uint *)(param_2 + 0x2c) = (uint)(cVar39 != '\x7f');
joined_r0x0044ae55:
  if ((uVar43 & 0x200) != 0) {
LAB_0044aa9e:
    lVar37 = local_1d8[2];
    if (lVar37 != 0) {
LAB_0044aaa7:
      pcVar28 = "excluded";
      pbVar36 = pbVar42;
      do {
        bVar11 = *pcVar28;
        if (bVar11 == *pbVar36) {
          if (bVar11 == 0) goto code_r0x0044aae3;
        }
        else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[*pbVar36]) goto LAB_0044aaf7;
        pcVar28 = pcVar28 + 1;
        pbVar36 = pbVar36 + 1;
      } while( true );
    }
  }
LAB_0044ab00:
  if ((pbVar32 == (byte *)0x0) || (bVar11 = *pbVar32, bVar11 == 0)) {
    cVar39 = '\0';
  }
  else {
    cVar39 = '\0';
    pbVar36 = pbVar32;
    do {
      pbVar36 = pbVar36 + 1;
      cVar39 = cVar39 + sqlite3UpperToLower[bVar11];
      bVar11 = *pbVar36;
    } while (bVar11 != 0);
  }
  local_1b0 = (long *)plVar21[0xc];
  uVar43 = (uint)*(short *)((long)plVar21 + 0x36);
  if ((int)uVar43 < 1) {
    uVar19 = 0;
  }
  else {
    plVar33 = (long *)plVar21[1];
    uVar19 = 0;
    do {
      iVar16 = (int)uVar19;
      if (*(char *)((long)plVar33 + 0xb) == cVar39) {
        lVar37 = 0;
        do {
          bVar11 = *(byte *)(*plVar33 + lVar37);
          if (bVar11 == pbVar32[lVar37]) {
            if (bVar11 == 0) {
              if (*(short *)((long)plVar21 + 0x34) == iVar16) {
                uVar19 = 0xffffffff;
                goto LAB_0044abc8;
              }
              if ((int)uVar43 <= iVar16) goto LAB_0044af1c;
              goto LAB_0044abc8;
            }
          }
          else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[pbVar32[lVar37]]) break;
          lVar37 = lVar37 + 1;
        } while( true );
      }
      uVar19 = (ulong)(iVar16 + 1U);
      plVar33 = plVar33 + 2;
    } while (iVar16 + 1U != uVar43);
  }
LAB_0044af1c:
  iVar16 = sqlite3IsRowid();
  if (iVar16 != 0) {
    uVar19 = uVar19 & 0xffffffff;
    if ((*(byte *)((long)plVar21 + 0x31) & 2) == 0) {
      uVar19 = 0xffffffff;
    }
    if ((int)uVar19 < (int)uVar43) {
LAB_0044abc8:
      iVar23 = *(int *)(param_2 + 0x2c);
      sVar12 = (short)uVar19;
      iVar16 = (int)uVar19;
      if (iVar23 == 2) {
        if (1 < *(byte *)((long)plVar45 + 0x10c)) {
          *(short *)(param_2 + 0x30) = sVar12;
          bVar11 = 0xa6;
          *(long **)(param_2 + 0x40) = plVar21;
          goto LAB_0044ac32;
        }
        iVar23 = *(int *)(local_1d8[2] + 0x48);
        if (((*(byte *)(plVar21 + 6) & 0x20) != 0) && (iVar16 != -1)) {
          sVar12 = sqlite3TableColumnToStorage_part_0(plVar21,uVar19);
        }
        *(int *)(param_2 + 0x2c) = sVar12 + iVar23;
      }
      else {
        *(long **)(param_2 + 0x40) = plVar21;
        if (*(char *)((long)plVar45 + 0xc5) == '\0') {
          *(short *)(param_2 + 0x30) = sVar12;
          if (iVar16 == -1) {
            param_2[1] = 0x44;
          }
          else {
            uVar43 = 0xffffffff;
            if (iVar23 == 0) {
              if (iVar16 < 0x20) {
                uVar43 = 1 << ((byte)uVar19 & 0x1f) | *(uint *)((long)plVar45 + 0xbc);
              }
              bVar11 = 0x4d;
              *(uint *)((long)plVar45 + 0xbc) = uVar43;
              goto LAB_0044ac32;
            }
            if (iVar16 < 0x20) {
              uVar43 = 1 << ((byte)uVar19 & 0x1f) | *(uint *)(plVar45 + 0x18);
            }
            *(uint *)(plVar45 + 0x18) = uVar43;
          }
          bVar11 = 0x4d;
          goto LAB_0044ac32;
        }
        iVar23 = (uVar43 + 1) * iVar23 + (int)local_1d8[2];
        if (((*(byte *)(plVar21 + 6) & 0x20) != 0) && (iVar16 != -1)) {
          sVar12 = sqlite3TableColumnToStorage_part_0(plVar21,uVar19);
        }
        *(int *)(param_2 + 0x2c) = iVar23 + 1 + (int)sVar12;
      }
      bVar11 = 0xaf;
      goto LAB_0044ac32;
    }
  }
  iVar23 = iVar23 + 1;
  uVar43 = *(uint *)(local_1d8 + 5);
LAB_0044af5a:
  if (iVar23 == 1) {
LAB_0044a303:
    if (piVar26 != (int *)0x0) {
LAB_0044a308:
      if ((((uVar43 & 0x28) == 0) && (iVar23 = sqlite3IsRowid(), iVar23 != 0)) &&
         ((*(byte *)(*(long *)(piVar26 + 8) + 0x31) & 2) == 0)) {
        bVar11 = 0xa6;
        param_2[0x30] = 0xff;
        param_2[0x31] = 0xff;
        param_2[1] = 0x44;
LAB_0044ac32:
        iVar16 = 1;
        if ((*(uint *)(param_2 + 4) & 0x804000) == 0) goto LAB_0044ac47;
        *param_2 = bVar11;
        *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x800000;
        goto LAB_0044ac93;
      }
    }
LAB_0044a312:
    iVar23 = 1;
  }
LAB_0044a31a:
  if (((char)uVar43 < '\0') && (local_162 != false)) {
    piVar34 = (int *)local_1d8[2];
    if (0 < *piVar34) {
      plVar21 = (long *)(piVar34 + 4);
      iVar16 = 0;
      do {
        if ((*(byte *)((long)piVar34 + (long)iVar16 * 0x18 + 0x19) & 3) == 0) {
          lVar37 = *plVar21;
          if (lVar37 == 0) {
            if (pbVar32 == (byte *)0x0) {
LAB_0044b206:
              pcVar28 = *(char **)(piVar34 + (long)iVar16 * 6 + 2);
              if (((uVar43 & 1) == 0) && ((*(uint *)(pcVar28 + 4) & 0x10) != 0)) {
                sqlite3ErrorMsg(plVar45,"misuse of aliased aggregate %s",lVar37);
                goto LAB_00449c6a;
              }
              if (((*(uint *)(pcVar28 + 4) & 0x8000) != 0) &&
                 (((uVar43 & 0x4000) == 0 || (plVar27 != local_1d8)))) {
                sqlite3ErrorMsg(plVar45,"misuse of aliased window function %s",lVar37);
                goto LAB_00449c6a;
              }
              cVar39 = *pcVar28;
              if (cVar39 == -0x51) {
                cVar39 = pcVar28[2];
              }
              if (cVar39 == -0x50) {
LAB_00449c48:
                if (**(int **)(pcVar28 + 0x20) != 1) {
                  sqlite3ErrorMsg(plVar45,"row value misused");
                  goto LAB_00449c6a;
                }
              }
              else if (cVar39 == -0x77) {
                pcVar28 = *(char **)(pcVar28 + 0x20);
                goto LAB_00449c48;
              }
              resolveAlias(plVar45,piVar34,iVar16,param_2,local_168);
              if ((*(byte *)((long)plVar45 + 0x10c) < 2) ||
                 (puVar20 = (undefined8 *)plVar45[0x31], puVar20 == (undefined8 *)0x0))
              goto LAB_0044ac93;
              goto LAB_0044b2bd;
            }
          }
          else if (pbVar32 != (byte *)0x0) {
            lVar48 = 0;
            do {
              bVar11 = *(byte *)(lVar37 + lVar48);
              if (bVar11 == pbVar32[lVar48]) {
                if (bVar11 == 0) goto LAB_0044b206;
              }
              else if (sqlite3UpperToLower[bVar11] != sqlite3UpperToLower[pbVar32[lVar48]]) break;
              lVar48 = lVar48 + 1;
            } while( true );
          }
        }
        iVar16 = iVar16 + 1;
        plVar21 = plVar21 + 3;
      } while (iVar16 != *piVar34);
    }
  }
LAB_0044a32a:
  local_1d8 = (long *)local_1d8[3];
  local_168 = local_168 + 1;
  if (local_1d8 == (long *)0x0) goto LAB_0044b4a9;
  goto LAB_0044a33c;
LAB_0044b327:
  if ((uVar43 & 0x200) != 0) {
LAB_0044b121:
    lVar37 = local_1d8[2];
    plVar21 = (long *)0x0;
joined_r0x0044af01:
    if (lVar37 != 0) goto LAB_0044aaa7;
  }
  if (iVar23 != 1) goto LAB_0044a32a;
  goto LAB_0044a303;
code_r0x0044aae3:
  plVar21 = *(long **)(*(long *)(lVar37 + 0x40) + 0x28);
  param_2[0x2c] = 2;
  param_2[0x2d] = 0;
  param_2[0x2e] = 0;
  param_2[0x2f] = 0;
LAB_0044aaf7:
  if (plVar21 != (long *)0x0) goto LAB_0044ab00;
  goto LAB_0044af5a;
  while (puVar20 = (undefined8 *)puVar20[3], puVar20 != (undefined8 *)0x0) {
LAB_0044b2bd:
    if (param_2 == (byte *)*puVar20) {
      *puVar20 = 0;
      break;
    }
  }
LAB_0044ac93:
  if ((*(long *)(*plVar45 + 0x1f0) != 0) &&
     (((bVar11 = *param_2, bVar11 == 0xa6 || (bVar11 == 0x4d)) && (local_1b0 != (long *)0x0)))) {
    lVar18 = *(long *)(*plVar45 + 0x20);
    if ((long *)*(long *)(lVar18 + 0x18) == local_1b0) {
      iVar23 = 0;
    }
    else {
      iVar23 = 0;
      plVar21 = (long *)(lVar18 + 0x38);
      do {
        iVar23 = iVar23 + 1;
        lVar18 = *plVar21;
        plVar21 = plVar21 + 4;
      } while ((long *)lVar18 != local_1b0);
    }
    if (bVar11 == 0x4d) {
      puVar20 = (undefined8 *)plVar45[0x15];
LAB_0044b80f:
      if (puVar20 != (undefined8 *)0x0) {
        sVar12 = *(short *)(param_2 + 0x30);
        if (sVar12 < 0) {
          sVar12 = *(short *)((long)puVar20 + 0x34);
          pcVar28 = "ROWID";
          if (-1 < sVar12) goto LAB_0044b826;
        }
        else {
LAB_0044b826:
          pcVar28 = *(char **)((long)sVar12 * 0x10 + puVar20[1]);
        }
        iVar23 = sqlite3AuthReadCol(plVar45,*puVar20,pcVar28,iVar23);
        if (iVar23 == 2) {
          *param_2 = 0x78;
        }
      }
    }
    else {
      piVar26 = (int *)local_1d8[1];
      if (0 < *piVar26) {
        piVar34 = piVar26 + 0x12;
        iVar16 = 0;
        do {
          if (*(int *)(param_2 + 0x2c) == *piVar34) {
            puVar20 = *(undefined8 **)(piVar26 + (long)iVar16 * 0x1c + 10);
            goto LAB_0044b80f;
          }
          iVar16 = iVar16 + 1;
          piVar34 = piVar34 + 0x1c;
        } while (iVar16 != *piVar26);
      }
    }
  }
  *(int *)(plVar27 + 4) = (int)plVar27[4] + 1;
  while (plVar27 != local_1d8) {
    plVar27 = (long *)plVar27[3];
    *(int *)(plVar27 + 4) = (int)plVar27[4] + 1;
  }
LAB_00449d8d:
  cVar39 = '\x01';
  goto LAB_00449c1b;
LAB_0044b4a9:
  if (local_162 != false) {
LAB_0044afb7:
    if ((param_2[4] & 0x40) == 0) {
LAB_0044b004:
      iVar23 = sqlite3ExprIdToTrueFalse(param_2);
      if (iVar23 == 0) {
        pcVar28 = "no such column";
        iVar16 = 0;
        iVar23 = 0;
        if (pbVar24 == (byte *)0x0) goto LAB_0044ba9e;
        goto LAB_0044b03b;
      }
    }
    else {
      if (*(char *)(lVar18 + 0xc5) == '\0') {
        uVar19 = *(ulong *)(lVar18 + 0x30);
        if ((*(byte *)((long)plVar27 + 0x2a) & 1) == 0) {
          uVar43 = (uint)(uVar19 >> 0x1e);
        }
        else {
          if (((uint)uVar19 & 0x50000001) == 0x40000001) goto LAB_0044bac5;
          uVar43 = (uint)(uVar19 >> 0x1d);
        }
        if ((uVar43 & 1) == 0) goto LAB_0044b004;
      }
LAB_0044bac5:
      sqlite3_log(0x1c,"double-quoted string literal: \"%w\"",pbVar32);
      *param_2 = 0x74;
      param_2[0x40] = 0;
      param_2[0x41] = 0;
      param_2[0x42] = 0;
      param_2[0x43] = 0;
      param_2[0x44] = 0;
      param_2[0x45] = 0;
      param_2[0x46] = 0;
      param_2[0x47] = 0;
    }
    goto LAB_00449d8d;
  }
  iVar16 = 0;
  pcVar28 = "no such column";
LAB_0044b4d2:
  iVar23 = iVar16;
  if (pbVar24 == (byte *)0x0) {
    if (pbVar42 == (byte *)0x0) {
LAB_0044ba9e:
      sqlite3ErrorMsg(plVar45,"%s: %s",pcVar28,pbVar32);
    }
    else {
      sqlite3ErrorMsg(plVar45,"%s: %s.%s",pcVar28,pbVar42,pbVar32);
    }
  }
  else {
LAB_0044b03b:
    iVar16 = iVar23;
    sqlite3ErrorMsg(plVar45,"%s: %s.%s.%s",pcVar28,pbVar24,pbVar42,pbVar32);
  }
  *(undefined1 *)((long)plVar45 + 0x1d) = 1;
  uVar3 = *(undefined2 *)(param_2 + 0x30);
  *(int *)((long)plVar27 + 0x24) = *(int *)((long)plVar27 + 0x24) + 1;
  bVar11 = piVar26 != (int *)0x0 & (byte)~(byte)((ushort)uVar3 >> 8) >> 7;
LAB_0044b07b:
  if (bVar11 != 0) {
    uVar19 = sqlite3ExprColUsed_isra_0(uVar3,*(undefined8 *)(param_2 + 0x40));
    *(ulong *)(piVar26 + 0x16) = *(ulong *)(piVar26 + 0x16) | uVar19;
  }
  uVar43 = *(uint *)(param_2 + 4);
  bVar51 = 0xa6;
  bVar11 = 0xa6;
  if ((uVar43 & 0x804000) == 0) {
LAB_0044ac47:
    bVar51 = bVar11;
    if (*(long *)(param_2 + 0x10) != 0) {
      sqlite3ExprDeleteNN(lVar18);
    }
    param_2[0x10] = 0;
    param_2[0x11] = 0;
    param_2[0x12] = 0;
    param_2[0x13] = 0;
    param_2[0x14] = 0;
    param_2[0x15] = 0;
    param_2[0x16] = 0;
    param_2[0x17] = 0;
    if (*(long *)(param_2 + 0x18) != 0) {
      sqlite3ExprDeleteNN(lVar18);
    }
    param_2[0x18] = 0;
    param_2[0x19] = 0;
    param_2[0x1a] = 0;
    param_2[0x1b] = 0;
    param_2[0x1c] = 0;
    param_2[0x1d] = 0;
    param_2[0x1e] = 0;
    param_2[0x1f] = 0;
    uVar43 = *(uint *)(param_2 + 4);
  }
  *param_2 = bVar51;
  *(uint *)(param_2 + 4) = uVar43 | 0x800000;
  if (iVar16 == 1) goto LAB_0044ac93;
LAB_00449c6a:
  cVar39 = '\x02';
LAB_00449c1b:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return cVar39;
}

