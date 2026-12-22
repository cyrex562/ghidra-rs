
void sqlite3GenerateConstraintChecks
               (long *param_1,undefined8 *param_2,long param_3,undefined4 param_4,int param_5,
               uint param_6,int param_7,char param_8,byte param_9,undefined4 param_10,
               undefined4 *param_11,long param_12,long *param_13)

{
  char cVar1;
  undefined2 uVar2;
  long lVar3;
  long *plVar4;
  code *pcVar5;
  bool bVar6;
  undefined1 auVar7 [16];
  ushort uVar8;
  short sVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  long lVar14;
  long *plVar15;
  long lVar16;
  undefined1 (*pauVar17) [16];
  undefined8 uVar18;
  int iVar19;
  int iVar20;
  long *plVar21;
  long lVar22;
  long lVar23;
  uint uVar24;
  int iVar25;
  undefined1 *puVar26;
  int iVar27;
  undefined8 *puVar28;
  undefined4 uVar29;
  ulong uVar30;
  int iVar31;
  int iVar32;
  int *piVar33;
  byte bVar34;
  uint uVar35;
  bool bVar36;
  long in_FS_OFFSET;
  bool bVar37;
  bool bVar38;
  bool bVar39;
  long *local_170;
  long local_158;
  int local_150;
  int local_138;
  byte local_11d;
  long *local_110;
  uint local_100;
  int local_f4;
  int local_f0;
  int local_ec;
  undefined4 local_e8;
  uint local_e0;
  int local_dc;
  long local_d8;
  int local_cc;
  uint local_bc;
  int local_a0;
  undefined8 local_90;
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined8 local_58;
  long local_50;
  long local_40;
  
  local_11d = param_9;
  local_170 = param_13;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(uint *)(param_2 + 6) & 0x80) != 0) {
    local_158 = param_2[2];
    if (local_158 != 0) {
      do {
        if ((*(byte *)(local_158 + 99) & 3) == 2) {
          local_100 = (uint)*(ushort *)(local_158 + 0x5e);
          goto LAB_00499944;
        }
        local_158 = *(long *)(local_158 + 0x28);
      } while (local_158 != 0);
    }
                    /* WARNING: Does not return */
    pcVar5 = (code *)invalidInstructionException();
    (*pcVar5)();
  }
  local_100 = 1;
  local_158 = 0;
LAB_00499944:
  lVar3 = *param_1;
  plVar4 = (long *)param_1[2];
  if (((*(uint *)(param_2 + 6) & 0x800) != 0) &&
     (iVar27 = (int)*(short *)((long)param_2 + 0x36), 0 < iVar27)) {
    iVar32 = 2;
    bVar38 = false;
    iVar10 = 0;
    local_138 = 0;
    do {
      uVar30 = 0;
      do {
        while( true ) {
          puVar28 = (undefined8 *)(uVar30 * 0x10 + param_2[1]);
          bVar34 = *(byte *)(puVar28 + 1) & 0xf;
          if (((*(byte *)(puVar28 + 1) & 0xf) != 0) &&
             ((int)*(short *)((long)param_2 + 0x34) != (int)uVar30)) break;
LAB_004999e0:
          uVar30 = uVar30 + 1;
          if (iVar27 <= (int)uVar30) goto LAB_00499ac0;
        }
        uVar8 = *(ushort *)((long)puVar28 + 0xe) & 0x60;
        if ((uVar8 != 0) && ((bool)(bVar38 ^ 1))) {
          iVar10 = iVar10 + 1;
          goto LAB_004999e0;
        }
        if ((param_12 != 0) && (*(int *)(param_12 + uVar30 * 4) < 0)) {
          if (uVar8 == 0) goto LAB_004999e0;
          if (param_9 != 0xb) {
            bVar34 = param_9;
            if (param_9 == 5) goto LAB_0049a740;
            goto LAB_00499a54;
          }
          if (bVar34 != 0xb) {
            if (bVar34 == 5) goto LAB_0049a740;
            goto LAB_00499a54;
          }
          if ((*(byte *)(param_2 + 6) & 0x20) != 0) {
            sqlite3TableColumnToStorage_part_0(param_2,uVar30 & 0xffffffff);
          }
LAB_0049a777:
          plVar15 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar15 = param_1;
          }
          *(undefined1 *)((long)plVar15 + 0x21) = 1;
LAB_0049a794:
          lVar14 = sqlite3MPrintf(lVar3,"%s.%s",*param_2,*puVar28);
          sqlite3VdbeAddOp3(plVar4,0x44,0x513);
          if (*(char *)(*plVar4 + 99) == '\0') {
            lVar23 = (long)(int)plVar4[0x13];
            lVar22 = lVar23 * 3 + -3;
            lVar16 = plVar4[0x12];
            *(undefined1 *)(lVar16 + 1 + lVar22 * 8) = 0xf9;
            *(long *)(lVar16 + 0x10 + lVar22 * 8) = lVar14;
          }
          else {
            if (lVar14 != 0) {
              sqlite3DbFreeNN(*plVar4,lVar14);
            }
            lVar23 = (long)(int)plVar4[0x13];
          }
          if (0 < (int)lVar23) {
            *(undefined2 *)(plVar4[0x12] + (lVar23 * 3 + -3) * 8 + 2) = 1;
          }
          goto LAB_004999e0;
        }
        if (param_9 == 0xb) {
          if (bVar34 != 0xb) goto LAB_00499a3e;
          bVar34 = 2;
        }
        else {
          bVar34 = param_9;
LAB_00499a3e:
          if (bVar34 == 5) {
LAB_0049a740:
            if ((bVar38) || (*(short *)((long)puVar28 + 0xc) == 0)) {
              if ((*(uint *)(param_2 + 6) & 0x20) != 0) {
                sqlite3TableColumnToStorage_part_0(param_2);
              }
              goto LAB_0049a777;
            }
            iVar25 = (int)uVar30 + 1 + param_6;
            if ((*(uint *)(param_2 + 6) & 0x20) != 0) {
              uVar35 = param_6;
              sVar9 = sqlite3TableColumnToStorage_part_0(param_2);
              iVar25 = sVar9 + 1 + uVar35;
            }
            iVar13 = (int)plVar4[0x13];
            if (iVar13 < *(int *)((long)plVar4 + 0x9c)) {
              *(int *)(plVar4 + 0x13) = iVar13 + 1;
              lVar23 = (long)iVar13;
              lVar14 = plVar4[0x12];
              *(int *)(lVar14 + 4 + lVar23 * 0x18) = iVar25;
              *(undefined8 *)(lVar14 + 8 + lVar23 * 0x18) = 0;
              *(undefined8 *)(lVar14 + 0x10 + lVar23 * 0x18) = 0;
              *(undefined4 *)(lVar14 + lVar23 * 0x18) = 0x33;
            }
            else {
              iVar13 = growOp3(plVar4,0x33,iVar25,0,0);
            }
            uVar8 = *(ushort *)((long)puVar28 + 0xc);
            local_138 = local_138 + 1;
            if ((uVar8 == 0) || (*(char *)((long)param_2 + 0x3f) != '\0')) {
LAB_0049b7ce:
              uVar18 = 0;
            }
            else {
              piVar33 = (int *)param_2[10];
              uVar18 = 0;
              if (piVar33 != (int *)0x0) {
                if (*piVar33 < (int)(uint)uVar8) goto LAB_0049b7ce;
                uVar18 = *(undefined8 *)(piVar33 + (long)(int)(uVar8 - 1) * 6 + 2);
              }
            }
            sqlite3ExprCodeCopy(param_1,uVar18,iVar25);
            if (iVar13 < 0) {
              iVar13 = (int)plVar4[0x13] + -1;
            }
            puVar26 = &dummy_68;
            if (*(char *)(*plVar4 + 99) == '\0') {
              puVar26 = (undefined1 *)(plVar4[0x12] + (long)iVar13 * 0x18);
            }
            *(int *)(puVar26 + 8) = (int)plVar4[0x13];
            goto LAB_004999e0;
          }
        }
        if ((uVar8 == 0) && (bVar38)) goto LAB_004999e0;
LAB_00499a54:
        sVar9 = (short)uVar30;
        if ((*(byte *)(param_2 + 6) & 0x20) != 0) {
          sVar9 = sqlite3TableColumnToStorage_part_0(param_2,uVar30 & 0xffffffff);
        }
        if (bVar34 == 3) goto LAB_0049a794;
        if (bVar34 < 4) {
          if (bVar34 == 1) goto LAB_0049a794;
          if (bVar34 == 2) goto LAB_0049a777;
        }
        uVar30 = uVar30 + 1;
        sqlite3VdbeAddOp3(plVar4,0x32,sVar9 + 1 + param_6);
      } while ((int)uVar30 < iVar27);
LAB_00499ac0:
      if ((local_138 == 0 && iVar10 == 0) || (iVar32 == 1)) break;
      if ((local_138 != 0) && ((*(byte *)(param_2 + 6) & 0x60) != 0)) {
        sqlite3ComputeGeneratedColumns(param_1,param_6 + 1,param_2);
      }
      iVar32 = 1;
      bVar38 = true;
    } while( true );
  }
  piVar33 = (int *)param_2[4];
  bVar38 = false;
  if ((piVar33 != (int *)0x0) && ((*(byte *)(lVar3 + 0x31) & 2) == 0)) {
    iVar27 = *piVar33;
    *(uint *)(param_1 + 8) = ~param_6;
    bVar34 = 2;
    if (param_9 != 0xb) {
      bVar34 = param_9;
    }
    if (0 < iVar27) {
      plVar15 = (long *)(piVar33 + 2);
      iVar27 = 0;
LAB_00499c3a:
      lVar14 = *plVar15;
      if (param_12 != 0) {
        do {
          local_58 = 0;
          local_68 = (undefined1  [16])0x0;
          local_78 = ZEXT816(0x40a670) << 0x40;
          local_50 = param_12;
          if (lVar14 == 0) {
            if (*piVar33 <= iVar27 + 1) goto LAB_00499d1f;
          }
          else {
            walkExpr(local_78,lVar14);
            uVar8 = local_58._4_2_;
            if (param_8 == '\0') {
              uVar8 = local_58._4_2_ & 0xfffd;
            }
            if (uVar8 != 0) goto code_r0x00499cc9;
            if (*piVar33 <= iVar27 + 1) goto LAB_00499d1f;
          }
          iVar27 = iVar27 + 1;
          plVar15 = plVar15 + 3;
          lVar14 = *plVar15;
        } while( true );
      }
      if (!bVar38) goto LAB_0049a938;
      goto LAB_00499b79;
    }
LAB_00499d1f:
    *(undefined4 *)(param_1 + 8) = 0;
  }
  local_90 = param_2[2];
  if (param_13 == (long *)0x0) {
LAB_0049b038:
    local_110 = (long *)0x0;
    bVar6 = false;
LAB_00499eae:
    uVar30 = *(ulong *)(lVar3 + 0x30);
    if ((uVar30 & 0x6000) == 0) goto LAB_0049a520;
LAB_00499ec0:
    if ((uVar30 & 0x2000) == 0) {
      if ((*(byte *)(*param_1 + 0x31) & 0x40) != 0) {
        cVar1 = *(char *)((long)param_2 + 0x3f);
joined_r0x0049b360:
        if ((cVar1 == '\0') &&
           ((lVar14 = findElementWithHash(param_2[0xc] + 0x50,*param_2,0),
            *(long *)(lVar14 + 0x10) != 0 || (param_2[9] != 0)))) {
          local_d8 = 0;
          goto LAB_00499efc;
        }
      }
      goto LAB_0049a520;
    }
    local_d8 = sqlite3TriggersExist(param_1,param_2,0x7f,0,0);
    if (local_d8 == 0) {
      if ((*(byte *)(*param_1 + 0x31) & 0x40) != 0) {
        cVar1 = *(char *)((long)param_2 + 0x3f);
        goto joined_r0x0049b360;
      }
      goto LAB_0049a520;
    }
LAB_00499efc:
    local_f0 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = local_f0;
    sqlite3VdbeAddOp3(plVar4,0x46,0,local_f0,0);
    local_e0 = *(int *)((long)param_1 + 0x44) - 1;
    *(uint *)((long)param_1 + 0x44) = local_e0;
  }
  else {
    if (*param_13 != 0) {
      if (local_90 == 0) goto LAB_0049b038;
      iVar27 = 0;
      lVar14 = local_90;
      do {
        lVar14 = *(long *)(lVar14 + 0x28);
        iVar27 = iVar27 + 1;
      } while (lVar14 != 0);
      uVar30 = (ulong)local_90 >> 0x20;
      local_90 = CONCAT44((int)uVar30,iVar27);
      local_110 = (long *)sqlite3DbMallocZero(lVar3,(long)iVar27 * 0x12);
      if (local_110 == (long *)0x0) goto LAB_0049a5d0;
      iVar10 = 0;
      plVar15 = local_110 + (long)iVar27 * 2;
      param_13[6] = (long)local_110;
      lVar14 = param_2[2];
      do {
        if (*param_13 == 0) break;
        if (param_13[7] != 0) {
          iVar27 = 0;
          lVar23 = lVar14;
          if (lVar14 == 0) {
            plVar21 = plVar15;
          }
          else {
            do {
              if (param_13[7] == lVar23) break;
              lVar23 = *(long *)(lVar23 + 0x28);
              iVar27 = iVar27 + 1;
            } while (lVar23 != 0);
            plVar21 = (long *)((long)iVar27 + (long)plVar15);
          }
          if ((char)*plVar21 == '\0') {
            *(char *)plVar21 = '\x01';
            lVar22 = (long)iVar10;
            lVar14 = param_2[2];
            iVar10 = iVar10 + 1;
            local_110[lVar22 * 2] = lVar23;
            *(int *)(local_110 + lVar22 * 2 + 1) = iVar27;
          }
        }
        param_13 = (long *)param_13[4];
      } while (param_13 != (long *)0x0);
      if (lVar14 != 0) {
        lVar23 = 0;
        do {
          if (*(char *)((long)plVar15 + lVar23) == '\0') {
            lVar22 = (long)iVar10;
            iVar10 = iVar10 + 1;
            local_110[lVar22 * 2] = lVar14;
            *(int *)(local_110 + lVar22 * 2 + 1) = (int)lVar23;
          }
          lVar14 = *(long *)(lVar14 + 0x28);
          lVar23 = lVar23 + 1;
        } while (lVar14 != 0);
      }
      bVar6 = true;
      goto LAB_00499eae;
    }
    local_110 = (long *)0x0;
    if ((char)param_13[5] != '\0') {
      bVar6 = false;
      local_11d = 6;
      goto LAB_00499eae;
    }
    bVar6 = false;
    local_170 = (long *)0x0;
    uVar30 = *(ulong *)(lVar3 + 0x30);
    local_11d = 4;
    if ((uVar30 & 0x6000) != 0) goto LAB_00499ec0;
LAB_0049a520:
    local_d8 = 0;
    local_e0 = 0;
    local_f0 = 0;
  }
  lVar14 = local_90;
  if (param_8 == '\0' || local_158 != 0) {
    bVar39 = false;
    if (bVar6) {
      local_138 = (int)local_110[1];
      if (*local_110 != 0) {
        local_e8 = 0;
        plVar15 = (long *)0x0;
        local_f4 = 0;
        local_cc = 0;
        local_a0 = 0;
        local_ec = 0;
        local_dc = 0;
        lVar14 = *local_110;
        iVar27 = local_138;
        goto LAB_00499fd6;
      }
      local_e8 = 0;
    }
    else {
      if (local_90 != 0) {
        local_e8 = 0;
        plVar15 = (long *)0x0;
        local_f4 = 0;
        local_cc = 0;
        local_a0 = 0;
        local_ec = 0;
        local_dc = 0;
        iVar27 = 0;
        goto LAB_00499fd6;
      }
      local_138 = 0;
      local_e8 = 0;
    }
  }
  else {
    iVar10 = *(int *)((long)param_1 + 0x44);
    iVar27 = iVar10 + -1;
    *(int *)((long)param_1 + 0x44) = iVar27;
    if (local_11d == 0xb) {
      uVar35 = (uint)*(byte *)((long)param_2 + 0x3e);
      if (uVar35 == 0xb) {
        uVar35 = 2;
        uVar24 = 2;
        if (local_170 != (long *)0x0) goto LAB_0049ae15;
        if (param_7 != 0) {
          local_dc = 0;
          plVar15 = (long *)0x0;
          local_ec = 0;
          uVar35 = 2;
          goto LAB_0049b8c0;
        }
        plVar15 = (long *)0x0;
        sqlite3VdbeAddOp3(plVar4,0x21,param_4,iVar27,param_6);
        local_dc = 0;
        local_ec = 0;
        goto LAB_0049af25;
      }
      uVar24 = uVar35;
      if (local_170 == (long *)0x0) {
        local_dc = 0;
        plVar15 = (long *)0x0;
        if (uVar35 == 5) goto LAB_0049b939;
        goto LAB_0049aec4;
      }
LAB_0049ae15:
      uVar35 = uVar24;
      lVar23 = *local_170;
      plVar15 = local_170;
      while ((lVar23 != 0 && (plVar15[7] != 0))) {
        plVar15 = (long *)plVar15[4];
        if (plVar15 == (long *)0x0) goto LAB_0049ae62;
        lVar23 = *plVar15;
      }
      if ((char)plVar15[5] == '\0') {
        if (local_170 != plVar15) {
          uVar35 = 4;
          goto LAB_0049ae62;
        }
        if (param_7 != 0) {
          local_dc = 0;
          local_ec = 0;
          uVar35 = 4;
          goto LAB_0049b8c0;
        }
        sqlite3VdbeAddOp3(plVar4,0x21,param_4,iVar27,param_6);
        local_dc = 0;
        local_ec = 0;
      }
      else {
        uVar35 = 6;
        if (local_170 != plVar15) {
LAB_0049ae62:
          local_dc = (int)plVar4[0x13];
          if (local_dc < *(int *)((long)plVar4 + 0x9c)) {
            *(int *)(plVar4 + 0x13) = local_dc + 1;
            lVar22 = (long)local_dc;
            lVar23 = plVar4[0x12];
            *(undefined8 *)(lVar23 + lVar22 * 0x18) = 0xb;
            *(undefined8 *)(lVar23 + 8 + lVar22 * 0x18) = 0;
            *(undefined8 *)(lVar23 + 0x10 + lVar22 * 0x18) = 0;
          }
          else {
            local_dc = growOp3(plVar4,0xb,0,0,0);
          }
          goto LAB_0049aeba;
        }
        if (param_7 != 0) {
          local_dc = 0;
          local_ec = 0;
          uVar35 = 6;
          goto LAB_0049b8c0;
        }
        sqlite3VdbeAddOp3(plVar4,0x21,param_4,iVar27,param_6);
        local_dc = 0;
        local_ec = 0;
LAB_0049b7e9:
        sqlite3UpsertDoUpdate(param_1,local_170,param_2,0,param_4);
      }
LAB_0049b810:
      sqlite3VdbeGoto_isra_0(plVar4,param_10);
      lVar23 = plVar4[3];
      local_cc = 0;
      local_e8 = 0;
      if (*(int *)(lVar23 + 0x44) + *(int *)(lVar23 + 0x48) < 0) goto LAB_0049b853;
LAB_0049af69:
      *(int *)(*(long *)(lVar23 + 0x50) + (long)-iVar10 * 4) = (int)plVar4[0x13];
    }
    else {
      uVar35 = (uint)local_11d;
      uVar24 = uVar35;
      if (local_170 != (long *)0x0) goto LAB_0049ae15;
      local_dc = 0;
      plVar15 = (long *)0x0;
LAB_0049aeba:
      if (uVar35 == 5) {
        local_ec = 0;
        if (local_11d != 5) {
LAB_0049b939:
          local_ec = 0;
          if (param_2[2] != 0) {
            local_ec = (int)plVar4[0x13];
            lVar23 = (long)local_ec;
            if (local_ec < *(int *)((long)plVar4 + 0x9c)) {
              local_ec = local_ec + 1;
              lVar22 = plVar4[0x12];
              *(int *)(plVar4 + 0x13) = local_ec;
              *(undefined8 *)(lVar22 + lVar23 * 0x18) = 0xb;
              *(undefined8 *)(lVar22 + 8 + lVar23 * 0x18) = 0;
              *(undefined8 *)(lVar22 + 0x10 + lVar23 * 0x18) = 0;
            }
            else {
              local_ec = growOp3(plVar4,0xb,0,0,0);
              local_ec = local_ec + 1;
            }
          }
        }
        if (param_7 != 0) {
          uVar35 = 5;
          goto LAB_0049b8c0;
        }
        sqlite3VdbeAddOp3(plVar4,0x21,param_4,iVar27,param_6);
LAB_0049b9cf:
        if (local_f0 == 0) {
          lVar23 = param_2[2];
          if (lVar23 != 0) {
            plVar21 = (long *)param_1[0x14];
            if ((long *)param_1[0x14] == (long *)0x0) {
              plVar21 = param_1;
            }
            *(undefined1 *)(plVar21 + 4) = 1;
            sqlite3GenerateRowIndexDelete_isra_0
                      (param_1,lVar23,*(undefined4 *)(param_2 + 6),param_4,param_5,0,
                       0xffffffffffffffff);
          }
          local_cc = 0;
          local_e8 = 1;
        }
        else {
          plVar21 = (long *)param_1[0x14];
          if ((long *)param_1[0x14] == (long *)0x0) {
            plVar21 = param_1;
          }
          *(undefined1 *)(plVar21 + 4) = 1;
          sqlite3GenerateRowDelete
                    (param_1,param_2,local_d8,param_4,param_5,param_6,1,0,5,1,0xffffffffffffffff);
          sqlite3VdbeAddOp3(plVar4,0x54,local_f0,1,0);
          local_cc = 1;
          local_e8 = 1;
        }
      }
      else {
LAB_0049aec4:
        local_ec = 0;
        if (param_7 != 0) {
LAB_0049b8c0:
          sqlite3VdbeAddOp3(plVar4,0x35,param_6,iVar27,param_7);
          if (0 < (int)plVar4[0x13]) {
            *(undefined2 *)(plVar4[0x12] + ((long)(int)plVar4[0x13] * 3 + -3) * 8 + 2) = 0x90;
          }
        }
        sqlite3VdbeAddOp3(plVar4,0x21,param_4,iVar27,param_6);
        if (uVar35 == 4) goto LAB_0049b810;
        if (uVar35 < 5) {
          if (2 < uVar35 - 1) {
            uVar35 = 2;
          }
        }
        else {
          if (uVar35 == 5) goto LAB_0049b9cf;
          if (uVar35 == 6) goto LAB_0049b7e9;
          uVar35 = 2;
        }
LAB_0049af25:
        sqlite3RowidConstraint(param_1,uVar35,param_2);
        local_cc = 0;
        local_e8 = 0;
      }
      lVar23 = plVar4[3];
      if (-1 < *(int *)(lVar23 + 0x44) + *(int *)(lVar23 + 0x48)) goto LAB_0049af69;
LAB_0049b853:
      resizeResolveLabel(lVar23,plVar4,-iVar10);
    }
    if ((local_170 == (long *)0x0) || (local_170 == plVar15)) {
      if (local_ec != 0) {
        local_a0 = (int)plVar4[0x13];
        if (local_a0 < *(int *)((long)plVar4 + 0x9c)) {
          lVar22 = (long)local_a0;
          iVar27 = local_a0 + 1;
          lVar23 = plVar4[0x12];
          *(int *)(plVar4 + 0x13) = iVar27;
          *(undefined8 *)(lVar23 + lVar22 * 0x18) = 0xb;
          *(undefined8 *)(lVar23 + 8 + lVar22 * 0x18) = 0;
          *(undefined8 *)(lVar23 + 0x10 + lVar22 * 0x18) = 0;
        }
        else {
          local_a0 = growOp3(plVar4,0xb,0,0,0);
          iVar27 = (int)plVar4[0x13];
        }
        iVar10 = local_ec + -1;
        if (local_ec + -1 < 0) {
          iVar10 = iVar27 + -1;
        }
        puVar26 = &dummy_68;
        if (*(char *)(*plVar4 + 99) == '\0') {
          puVar26 = (undefined1 *)(plVar4[0x12] + (long)iVar10 * 0x18);
        }
        *(int *)(puVar26 + 8) = iVar27;
        if (bVar6) {
          local_f4 = 0;
          local_138 = (int)local_110[1];
          lVar14 = *local_110;
          if (*local_110 != 0) goto LAB_0049b01c;
          local_bc = local_e0;
        }
        else {
          local_138 = 0;
          local_f4 = 0;
          if (local_90 != 0) {
LAB_0049b01c:
            bVar39 = local_dc != 0;
            iVar27 = local_138;
LAB_00499fd6:
            piVar33 = (int *)(param_3 + (long)iVar27 * 4);
            local_138 = *piVar33;
            local_bc = local_e0;
            if (local_138 != 0) {
              local_138 = 0;
              iVar10 = local_138;
              goto LAB_0049a05a;
            }
LAB_0049a001:
            iVar10 = local_138;
            if (!bVar6) goto LAB_0049a4b1;
            do {
              iVar10 = iVar10 + 1;
              if ((int)local_90 <= iVar10) {
LAB_0049a590:
                local_138 = iVar10;
                goto LAB_0049a594;
              }
              lVar14 = local_110[(long)iVar10 * 2];
              local_138 = (int)(local_110 + (long)iVar10 * 2)[1];
              if (lVar14 == 0) goto LAB_0049a594;
              piVar33 = (int *)(param_3 + (long)local_138 * 4);
              if (*piVar33 != 0) {
                iVar27 = local_138;
LAB_0049a05a:
                do {
                  local_138 = iVar10;
                  bVar37 = param_7 != 0;
                  if (local_170 != (long *)0x0) {
                    plVar15 = local_170;
                    do {
                      if ((*plVar15 == 0) || (plVar15[7] == lVar14)) {
                        if ((local_170 == plVar15) && (bVar39)) {
                          puVar26 = &dummy_68;
                          iVar10 = (int)plVar4[0x13] + -1;
                          if (-1 < local_dc) {
                            iVar10 = local_dc;
                          }
                          if (*(char *)(*plVar4 + 99) == '\0') {
                            puVar26 = (undefined1 *)(plVar4[0x12] + (long)iVar10 * 0x18);
                          }
                          *(int *)(puVar26 + 8) = (int)plVar4[0x13];
                        }
                        break;
                      }
                      plVar15 = (long *)plVar15[4];
                    } while (plVar15 != (long *)0x0);
                  }
                  iVar10 = *(int *)((long)param_1 + 0x44);
                  iVar32 = iVar10 + -1;
                  *(int *)((long)param_1 + 0x44) = iVar32;
                  if (!bVar38) {
                    sqlite3TableAffinity(plVar4,param_2,param_6 + 1);
                  }
                  if (*(long *)(lVar14 + 0x48) != 0) {
                    sqlite3VdbeAddOp3(plVar4,0x49,0,*piVar33,0);
                    uVar18 = *(undefined8 *)(lVar14 + 0x48);
                    *(uint *)(param_1 + 8) = ~param_6;
                    sqlite3ExprIfFalseDup_constprop_0(param_1,uVar18,iVar32);
                    *(undefined4 *)(param_1 + 8) = 0;
                  }
                  iVar13 = *piVar33;
                  iVar25 = iVar13 + 1;
                  if (*(short *)(lVar14 + 0x60) == 0) {
                    uVar8 = 0;
                    iVar19 = iVar13;
                  }
                  else {
                    lVar23 = 0;
                    do {
                      while( true ) {
                        iVar19 = iVar25 + (int)lVar23;
                        sVar9 = *(short *)(*(long *)(lVar14 + 8) + lVar23 * 2);
                        iVar31 = (int)sVar9;
                        if (sVar9 != -2) break;
                        lVar22 = *(long *)(lVar14 + 0x50);
                        *(uint *)(param_1 + 8) = ~param_6;
                        sqlite3ExprCodeCopy(param_1,*(undefined8 *)
                                                     (lVar22 + (long)(int)lVar23 * 0x18 + 8),iVar19)
                        ;
                        *(undefined4 *)(param_1 + 8) = 0;
LAB_0049a164:
                        uVar8 = *(ushort *)(lVar14 + 0x60);
                        lVar23 = lVar23 + 1;
                        if ((int)(uint)uVar8 <= (int)lVar23) goto LAB_0049a1b2;
                      }
                      if ((iVar31 != -1) && (sVar9 != *(short *)((long)param_2 + 0x34))) {
                        if (((*(byte *)(param_2 + 6) & 0x20) != 0) && (-1 < sVar9)) {
                          sVar9 = sqlite3TableColumnToStorage_part_0(param_2);
                          iVar31 = (int)sVar9;
                        }
                        sqlite3VdbeAddOp3(plVar4,0x4f,iVar31 + 1 + param_6,iVar19,0);
                        goto LAB_0049a164;
                      }
                      sqlite3VdbeAddOp3(plVar4,0x50,param_6,iVar19,0);
                      uVar8 = *(ushort *)(lVar14 + 0x60);
                      lVar23 = lVar23 + 1;
                    } while ((int)lVar23 < (int)(uint)uVar8);
LAB_0049a1b2:
                    iVar19 = *piVar33;
                  }
                  sqlite3VdbeAddOp3(plVar4,0x5f,iVar25,uVar8,iVar19);
                  bVar38 = local_158 == lVar14;
                  iVar10 = -iVar10;
                  if ((!bVar38) || (!(param_8 == '\0' && bVar37))) {
                    if (*(byte *)(lVar14 + 0x62) == 0) {
                      lVar14 = plVar4[3];
                      if (-1 < *(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48)) goto LAB_0049ada1;
                      resizeResolveLabel(lVar14,plVar4,iVar10);
                    }
                    else {
                      iVar31 = param_5 + iVar27;
                      iVar19 = iVar25;
                      if (local_11d != 0xb) {
                        uVar35 = (uint)local_11d;
                        if (plVar15 != (long *)0x0) goto LAB_0049a235;
LAB_0049a90e:
                        if ((((iVar27 != 0) || (*(long *)(lVar14 + 0x28) != 0)) || (!bVar38)) ||
                           (uVar35 != 5)) {
                          bVar36 = uVar35 == 5 || bVar37;
                          goto LAB_0049a24b;
                        }
                        uVar30 = *(ulong *)(lVar3 + 0x30);
                        if ((uVar30 & 0x2000) == 0) {
LAB_0049aa27:
                          if (((uVar30 & 0x4000) == 0) ||
                             ((param_2[9] == 0 &&
                              (lVar23 = findElementWithHash(param_2[0xc] + 0x50,*param_2,0),
                              *(long *)(lVar23 + 0x10) == 0)))) {
                            lVar14 = plVar4[3];
                            if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
                              resizeResolveLabel(lVar14,plVar4,iVar10);
                            }
                            else {
                              *(int *)(*(long *)(lVar14 + 0x50) + (long)iVar10 * 4) =
                                   (int)plVar4[0x13];
                            }
                            plVar15 = (long *)0x0;
                            bVar38 = true;
                            goto LAB_0049a001;
                          }
                        }
                        else {
                          lVar23 = sqlite3TriggersExist(param_1,param_2,0x7f,0);
                          if (lVar23 == 0) {
                            uVar30 = *(ulong *)(lVar3 + 0x30);
                            goto LAB_0049aa27;
                          }
                        }
                        iVar11 = sqlite3VdbeAddOp4Int
                                           (plVar4,0x1d,iVar31,iVar32,iVar25,
                                            *(undefined2 *)(lVar14 + 0x5e));
                        if ((*(byte *)(param_2 + 6) & 0x80) == 0) {
                          uVar35 = 5;
                          goto LAB_0049a849;
                        }
                        if (param_7 != 0) {
                          uVar35 = 5;
                          goto LAB_0049b3a5;
                        }
                        goto LAB_0049aa80;
                      }
                      uVar35 = (uint)*(byte *)(lVar14 + 0x62);
                      if (uVar35 == 0xb) {
                        uVar35 = 2;
                      }
                      if (plVar15 == (long *)0x0) goto LAB_0049a90e;
LAB_0049a235:
                      bVar36 = bVar37;
                      if ((char)plVar15[5] == '\0') {
                        uVar35 = 4;
                      }
                      else {
                        uVar35 = 6;
                      }
LAB_0049a24b:
                      iVar11 = sqlite3VdbeAddOp4Int
                                         (plVar4,0x1d,iVar31,iVar32,iVar25,
                                          *(undefined2 *)(lVar14 + 0x5e));
                      if (local_158 == lVar14) {
                        if (bVar36) {
                          if ((*(byte *)(param_2 + 6) & 0x80) == 0) goto LAB_0049a849;
LAB_0049a368:
                          if (param_7 != 0) {
LAB_0049b3a5:
                            uVar24 = *(byte *)(lVar14 + 99) & 3;
                            uVar30 = (ulong)uVar24;
                            iVar20 = iVar19;
                            if ((char)uVar24 == '\x02') {
                              iVar20 = iVar25;
                            }
                            if (*(ushort *)(local_158 + 0x5e) != 0) {
                              iVar12 = (uint)*(ushort *)(local_158 + 0x5e) + (int)plVar4[0x13];
                              uVar29 = 0x34;
                              lVar23 = 0;
                              do {
                                uVar18 = sqlite3LocateCollSeq
                                                   (param_1,*(undefined8 *)
                                                             (*(long *)(local_158 + 0x40) +
                                                             lVar23 * 8),uVar30);
                                sVar9 = *(short *)(*(long *)(local_158 + 8) + lVar23 * 2);
                                if (*(ushort *)(local_158 + 0x5e) - 1 == (int)lVar23) {
                                  uVar29 = 0x35;
                                  iVar12 = iVar32;
                                }
                                if (((*(byte *)(param_2 + 6) & 0x20) != 0) && (-1 < sVar9)) {
                                  sVar9 = sqlite3TableColumnToStorage_part_0(param_2,(int)sVar9);
                                }
                                uVar30 = 0xfffffffffffffffe;
                                sqlite3VdbeAddOp4(plVar4,uVar29,(int)sVar9 + param_7 + 1,iVar12,
                                                  iVar20 + (int)lVar23,uVar18);
                                if (0 < (int)plVar4[0x13]) {
                                  *(undefined2 *)
                                   (plVar4[0x12] + ((long)(int)plVar4[0x13] * 3 + -3) * 8 + 2) =
                                       0x90;
                                }
                                lVar23 = lVar23 + 1;
                              } while ((int)lVar23 < (int)(uint)*(ushort *)(local_158 + 0x5e));
                            }
                          }
                        }
                      }
                      else {
                        iVar19 = sqlite3GetTempRange(param_1,local_100);
                        if (bVar36) {
                          if ((*(byte *)(param_2 + 6) & 0x80) != 0) {
                            if (*(short *)(local_158 + 0x5e) != 0) {
                              lVar23 = 0;
                              do {
                                if (*(ushort *)(lVar14 + 0x60) != 0) {
                                  lVar22 = 0;
                                  do {
                                    if (*(short *)(*(long *)(local_158 + 8) + lVar23 * 2) ==
                                        *(short *)(*(long *)(lVar14 + 8) + lVar22 * 2)) {
                                      iVar20 = (int)(short)lVar22;
                                      goto LAB_0049a325;
                                    }
                                    lVar22 = lVar22 + 1;
                                  } while ((int)lVar22 < (int)(uint)*(ushort *)(lVar14 + 0x60));
                                }
                                iVar20 = -1;
LAB_0049a325:
                                sqlite3VdbeAddOp3(plVar4,0x5c,iVar31,iVar20,iVar19 + (int)lVar23);
                                lVar23 = lVar23 + 1;
                              } while ((int)lVar23 < (int)(uint)*(ushort *)(local_158 + 0x5e));
                            }
                            goto LAB_0049a368;
                          }
LAB_0049a849:
                          sqlite3VdbeAddOp3(plVar4,0x8c,iVar31,iVar19,0);
                          if (param_7 != 0) {
                            sqlite3VdbeAddOp3(plVar4,0x35,iVar19,iVar32,param_7);
                            if (0 < (int)plVar4[0x13]) {
                              *(undefined2 *)
                               (plVar4[0x12] + ((long)(int)plVar4[0x13] * 3 + -3) * 8 + 2) = 0x90;
                            }
                          }
                        }
                      }
                      if (uVar35 == 4) {
LAB_0049a6bc:
                        sqlite3VdbeGoto_isra_0(plVar4,param_10);
                        lVar14 = plVar4[3];
                        if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0)
                        goto LAB_0049a6dc;
LAB_0049a3b5:
                        *(int *)(*(long *)(lVar14 + 0x50) + (long)iVar10 * 4) = (int)plVar4[0x13];
                      }
                      else {
                        if ((int)uVar35 < 5) {
                          if (2 < uVar35 - 1) goto LAB_0049aa80;
                          sqlite3UniqueConstraint(param_1,uVar35,lVar14);
                        }
                        else {
                          if (uVar35 == 6) {
                            sqlite3UpsertDoUpdate(param_1,local_170,param_2,lVar14);
                            goto LAB_0049a6bc;
                          }
LAB_0049aa80:
                          lVar23 = plVar4[0x13];
                          if (local_f0 != 0) {
                            plVar21 = (long *)param_1[0x14];
                            if ((long *)param_1[0x14] == (long *)0x0) {
                              plVar21 = param_1;
                            }
                            local_cc = local_cc + 1;
                            *(undefined1 *)(plVar21 + 4) = 1;
                          }
                          if ((local_d8 == 0) || (!bVar37)) {
                            sqlite3GenerateRowDelete
                                      (param_1,param_2,local_d8,param_4,param_5,iVar19,
                                       (int)(short)local_100,0,5,bVar38,iVar31);
                          }
                          else {
                            sqlite3VdbeAddOp3(plVar4,0xa5,param_4,0,0);
                            sqlite3GenerateRowDelete
                                      (param_1,param_2,local_d8,param_4,param_5,iVar19,
                                       (int)(short)local_100,0,5,bVar38,iVar31);
                            sqlite3VdbeAddOp3(plVar4,0xa6,param_4,0,0);
                          }
                          local_e8 = 1;
                          if (local_f0 != 0) {
                            sqlite3VdbeAddOp3(plVar4,0x54,local_f0,1,0);
                            iVar32 = (int)plVar4[0x13];
                            if (iVar32 < *(int *)((long)plVar4 + 0x9c)) {
                              *(int *)(plVar4 + 0x13) = iVar32 + 1;
                              lVar16 = (long)iVar32;
                              lVar22 = plVar4[0x12];
                              *(undefined8 *)(lVar22 + lVar16 * 0x18) = 0xb;
                              *(undefined8 *)(lVar22 + 8 + lVar16 * 0x18) = 0;
                              *(undefined8 *)(lVar22 + 0x10 + lVar16 * 0x18) = 0;
                            }
                            else {
                              iVar32 = growOp3(plVar4,0xb,0,0);
                            }
                            lVar22 = plVar4[3];
                            if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
                              resizeResolveLabel(lVar22,plVar4);
                            }
                            else {
                              *(int *)(*(long *)(lVar22 + 0x50) + (long)(int)~local_bc * 4) =
                                   (int)plVar4[0x13];
                            }
                            local_bc = *(int *)((long)param_1 + 0x44) - 1;
                            *(uint *)((long)param_1 + 0x44) = local_bc;
                            if (*(long *)(lVar14 + 0x48) != 0) {
                              sqlite3VdbeAddOp3(plVar4,0x32,iVar13,local_bc,0);
                            }
                            if (0 < (int)lVar23 - iVar11) {
                              do {
                                iVar13 = iVar11;
                                if (iVar11 < 0) {
                                  iVar13 = (int)plVar4[0x13] + -1;
                                }
                                pauVar17 = (undefined1 (*) [16])&dummy_68;
                                if (*(char *)(*plVar4 + 99) == '\0') {
                                  pauVar17 = (undefined1 (*) [16])
                                             (plVar4[0x12] + (long)iVar13 * 0x18);
                                }
                                local_78 = *pauVar17;
                                lVar22 = *(long *)pauVar17[1];
                                local_68._0_8_ = lVar22;
                                auVar7 = local_68;
                                bVar34 = (*pauVar17)[0];
                                if (bVar34 != 0x8c) {
                                  uVar2 = *(undefined2 *)(*pauVar17 + 2);
                                  uVar35 = local_bc;
                                  if ((sqlite3OpcodeProperty[bVar34] & 1) == 0) {
                                    uVar35 = *(uint *)(*pauVar17 + 8);
                                  }
                                  local_68._0_4_ = SUB84(lVar22,0);
                                  lVar16 = (long)(int)local_68._0_4_;
                                  if ((*pauVar17)[1] != -3) {
                                    lVar16 = lVar22;
                                  }
                                  local_68 = auVar7;
                                  sqlite3VdbeAddOp4(plVar4,bVar34,*(undefined4 *)(*pauVar17 + 4),
                                                    uVar35,*(undefined4 *)(*pauVar17 + 0xc),lVar16,
                                                    (int)(char)(*pauVar17)[1]);
                                  if (0 < (int)plVar4[0x13]) {
                                    *(undefined2 *)
                                     (plVar4[0x12] + ((long)(int)plVar4[0x13] * 3 + -3) * 8 + 2) =
                                         uVar2;
                                  }
                                }
                                iVar11 = iVar11 + 1;
                              } while (iVar11 != (int)lVar23);
                            }
                            sqlite3UniqueConstraint(param_1,2,lVar14);
                            if (iVar32 < 0) {
                              iVar32 = (int)plVar4[0x13] + -1;
                            }
                            puVar26 = &dummy_68;
                            if (*(char *)(*plVar4 + 99) == '\0') {
                              puVar26 = (undefined1 *)(plVar4[0x12] + (long)iVar32 * 0x18);
                            }
                            *(int *)(puVar26 + 8) = (int)plVar4[0x13];
                            local_e8 = 1;
                          }
                        }
                        lVar14 = plVar4[3];
                        if (-1 < *(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48))
                        goto LAB_0049a3b5;
LAB_0049a6dc:
                        resizeResolveLabel(lVar14,plVar4,iVar10);
                      }
                      if (iVar25 != iVar19) {
                        if (local_100 == 1) {
                          if (iVar19 != 0) {
                            bVar34 = *(byte *)((long)param_1 + 0x1f);
                            if (bVar34 < 8) {
                              *(byte *)((long)param_1 + 0x1f) = bVar34 + 1;
                              *(int *)((long)param_1 + (ulong)bVar34 * 4 + 200) = iVar19;
                            }
                          }
                        }
                        else if ((int)param_1[5] < (int)local_100) {
                          *(uint *)(param_1 + 5) = local_100;
                          *(int *)((long)param_1 + 0x2c) = iVar19;
                        }
                      }
                      bVar38 = true;
                      if (((plVar15 == (long *)0x0) || (local_f4 == 0)) ||
                         ((plVar21 = (long *)plVar15[4], plVar21 != (long *)0x0 &&
                          ((*plVar21 != 0 && (plVar21[7] != 0)))))) goto LAB_0049a001;
                      sqlite3VdbeGoto_isra_0(plVar4,local_dc + 1);
                      iVar10 = (int)plVar4[0x13] + -1;
                      if (-1 < local_f4) {
                        iVar10 = local_f4;
                      }
                      puVar26 = &dummy_68;
                      if (*(char *)(*plVar4 + 99) == '\0') {
                        puVar26 = (undefined1 *)(plVar4[0x12] + (long)iVar10 * 0x18);
                      }
                      *(int *)(puVar26 + 8) = (int)plVar4[0x13];
                      local_f4 = 0;
                    }
                  }
                  else {
                    lVar14 = plVar4[3];
                    if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
                      resizeResolveLabel(lVar14,plVar4,iVar10);
                    }
                    else {
LAB_0049ada1:
                      *(int *)(*(long *)(lVar14 + 0x50) + (long)iVar10 * 4) = (int)plVar4[0x13];
                    }
                  }
                  bVar38 = true;
                  iVar10 = local_138;
                  if (bVar6) break;
LAB_0049a4b1:
                  do {
                    local_90 = *(long *)(local_90 + 0x28);
                    iVar27 = iVar27 + 1;
                    iVar10 = iVar27;
                    if (local_90 == 0) goto LAB_0049a590;
                    piVar33 = (int *)(param_3 + (long)iVar27 * 4);
                  } while (*piVar33 == 0);
                  lVar14 = local_90;
                  iVar10 = local_138;
                } while( true );
              }
            } while( true );
          }
          local_138 = 0;
          local_bc = local_e0;
        }
LAB_0049b1e0:
        sqlite3VdbeGoto_isra_0(plVar4,local_ec);
        iVar27 = (int)plVar4[0x13];
        iVar10 = iVar27 + -1;
        if (-1 < local_a0) {
          iVar10 = local_a0;
        }
        if (*(char *)(*plVar4 + 99) == '\0') {
          *(int *)(plVar4[0x12] + (long)iVar10 * 0x18 + 8) = iVar27;
          iVar27 = DAT_004db508;
        }
        goto joined_r0x0049b234;
      }
      if (bVar6) {
        local_138 = (int)local_110[1];
        if (*local_110 != 0) {
          local_f4 = 0;
          local_a0 = 0;
          bVar39 = local_dc != 0;
          lVar14 = *local_110;
          iVar27 = local_138;
          goto LAB_00499fd6;
        }
      }
      else {
        if (local_90 != 0) {
          local_f4 = 0;
          iVar27 = 0;
          local_a0 = 0;
          bVar39 = local_dc != 0;
          goto LAB_00499fd6;
        }
        local_138 = 0;
      }
      if (local_cc == 0) goto LAB_0049a5b4;
      sqlite3VdbeAddOp3(plVar4,0x14,local_f0,local_e0,0);
      local_bc = local_e0;
LAB_0049b6e8:
      if (param_7 != 0) {
        sqlite3VdbeAddOp3(plVar4,0x35,param_6,local_e0,param_7);
        if (0 < (int)plVar4[0x13]) {
          *(undefined2 *)(plVar4[0x12] + ((long)(int)plVar4[0x13] * 3 + -3) * 8 + 2) = 0x90;
        }
      }
      sqlite3VdbeAddOp3(plVar4,0x21,param_4,local_e0,param_6);
      sqlite3RowidConstraint(param_1,2,param_2);
    }
    else {
      local_f4 = (int)plVar4[0x13];
      if (local_f4 < *(int *)((long)plVar4 + 0x9c)) {
        *(int *)(plVar4 + 0x13) = local_f4 + 1;
        lVar22 = (long)local_f4;
        lVar23 = plVar4[0x12];
        *(undefined8 *)(lVar23 + lVar22 * 0x18) = 0xb;
        *(undefined8 *)(lVar23 + 8 + lVar22 * 0x18) = 0;
        *(undefined8 *)(lVar23 + 0x10 + lVar22 * 0x18) = 0;
      }
      else {
        local_f4 = growOp3(plVar4,0xb,0,0,0);
      }
      if (bVar6) {
        local_138 = (int)local_110[1];
        lVar14 = *local_110;
      }
      else {
        local_150 = 0;
        local_138 = local_150;
      }
      if (lVar14 != 0) {
        local_a0 = 0;
        goto LAB_0049b01c;
      }
      local_a0 = 0;
      local_bc = local_e0;
LAB_0049a594:
      iVar27 = DAT_004db508;
      if (local_ec != 0) goto LAB_0049b1e0;
joined_r0x0049b234:
      DAT_004db508 = iVar27;
      if (local_cc == 0) goto LAB_0049a5b4;
      sqlite3VdbeAddOp3(plVar4,0x14,local_f0,local_bc,0);
      if (local_158 == 0) goto LAB_0049b6e8;
      sqlite3VdbeGoto_isra_0(plVar4,local_e0);
    }
    lVar3 = plVar4[3];
    if (*(int *)(lVar3 + 0x44) + *(int *)(lVar3 + 0x48) < 0) {
      resizeResolveLabel(lVar3,plVar4);
    }
    else {
      *(int *)(*(long *)(lVar3 + 0x50) + (long)(int)~local_bc * 4) = (int)plVar4[0x13];
    }
  }
LAB_0049a5b4:
  if (((*(byte *)(param_2 + 6) & 0x80) == 0) &&
     (sqlite3VdbeAddOp3(plVar4,0x5f,param_6 + 1,(int)*(short *)(param_2 + 7),
                        *(undefined4 *)(param_3 + (long)local_138 * 4)), !bVar38)) {
    sqlite3TableAffinity(plVar4,param_2,0);
  }
  *param_11 = local_e8;
LAB_0049a5d0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
code_r0x00499cc9:
  if (bVar38) {
    iVar32 = *(int *)((long)param_1 + 0x44);
    iVar10 = iVar32 + -1;
    *(int *)((long)param_1 + 0x44) = iVar10;
  }
  else {
LAB_0049a938:
    sqlite3TableAffinity(plVar4,param_2,param_6 + 1);
LAB_00499b79:
    iVar32 = *(int *)((long)param_1 + 0x44);
    iVar10 = iVar32 + -1;
    *(int *)((long)param_1 + 0x44) = iVar10;
    if (lVar14 == 0) {
      if (*(char *)(lVar3 + 99) == '\0') {
        sqlite3ExprIfTrue(param_1,0,iVar10);
      }
      goto joined_r0x00499bc9;
    }
  }
  lVar14 = exprDup(lVar3,lVar14,0);
  if (*(char *)(lVar3 + 99) == '\0') {
    sqlite3ExprIfTrue(param_1,lVar14,iVar10);
  }
  if (lVar14 != 0) {
    sqlite3ExprDeleteNN(lVar3,lVar14);
  }
joined_r0x00499bc9:
  if (bVar34 == 4) {
    sqlite3VdbeGoto_isra_0(plVar4);
    lVar14 = plVar4[3];
    iVar10 = *(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48);
  }
  else {
    if (bVar34 == 5) {
      bVar34 = 2;
    }
    sqlite3HaltConstraint(param_1,0x113,bVar34,plVar15[1],0);
    lVar14 = plVar4[3];
    iVar10 = *(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48);
  }
  if (iVar10 < 0) {
    resizeResolveLabel(lVar14,plVar4,-iVar32);
  }
  else {
    *(int *)(*(long *)(lVar14 + 0x50) + (long)-iVar32 * 4) = (int)plVar4[0x13];
  }
  iVar27 = iVar27 + 1;
  plVar15 = plVar15 + 3;
  bVar38 = true;
  if (*piVar33 <= iVar27) goto LAB_00499d1f;
  goto LAB_00499c3a;
}

