
ulong sqlite3ExprCodeTarget(long *param_1,byte *param_2,uint param_3)

{
  char cVar1;
  undefined1 uVar2;
  ushort uVar3;
  char *pcVar4;
  uint *puVar5;
  long lVar6;
  code *pcVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  char cVar10;
  short sVar11;
  short sVar12;
  uint uVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  undefined4 uVar16;
  undefined4 uVar17;
  int iVar18;
  int iVar19;
  char *pcVar20;
  long lVar21;
  long *plVar22;
  long lVar23;
  size_t sVar24;
  undefined8 uVar25;
  undefined1 *puVar26;
  ulong uVar27;
  char cVar28;
  byte bVar29;
  ushort uVar30;
  char cVar31;
  undefined1 *puVar32;
  undefined8 *puVar33;
  undefined4 *puVar34;
  uint *puVar35;
  long *plVar36;
  undefined8 uVar37;
  int iVar38;
  undefined4 *puVar39;
  int *piVar40;
  byte bVar41;
  int iVar42;
  int iVar43;
  int *piVar44;
  byte bVar45;
  long in_FS_OFFSET;
  byte bVar46;
  long local_170;
  byte *local_168;
  int local_d0;
  int local_cc;
  int local_c8;
  int local_c4;
  undefined8 local_c0;
  undefined1 local_b8 [16];
  undefined1 auStack_a8 [16];
  undefined1 local_98 [16];
  undefined1 local_88 [16];
  undefined8 local_78;
  char *local_68 [4];
  undefined *local_48;
  long local_40;
  
  bVar46 = 0;
  plVar36 = (long *)param_1[2];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
LAB_004744f7:
  auVar9 = local_98;
  auVar8 = local_b8;
  local_d0 = 0;
  local_cc = 0;
  local_168 = param_2;
  if (param_2 != (byte *)0x0) {
LAB_00474512:
    bVar41 = *local_168;
    switch(bVar41) {
    case 0x13:
    case 0x71:
      uVar15 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(local_168 + 0x10),&local_d0);
      sqlite3VdbeAddOp3(plVar36,bVar41,uVar15,param_3,0);
      iVar18 = local_d0;
      goto LAB_00474804;
    case 0x14:
    case 0x89:
      if (*(char *)(*param_1 + 99) == '\0') {
        if (((bVar41 != 0x89) || ((local_168[5] & 8) == 0)) ||
           (**(int **)(*(long *)(local_168 + 0x20) + 0x20) == 1)) {
          if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
            uVar27 = sqlite3CodeSubselect(param_1,local_168);
            return uVar27;
          }
          goto LAB_004762e3;
        }
        if ((int)param_1[6] == 0) {
          sqlite3ErrorMsg(param_1,"sub-select returns %d columns - expected %d",
                          **(int **)(*(long *)(local_168 + 0x20) + 0x20),1);
        }
        goto LAB_004745b0;
      }
LAB_00475f40:
      uVar27 = 0;
      goto LAB_004745b3;
    default:
      goto switchD_0047452f_caseD_15;
    case 0x24:
      uVar13 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(local_168 + 0x10),param_3);
      if (param_3 != uVar13) {
        sqlite3VdbeAddOp3(plVar36,0x4f,uVar13,param_3,0);
      }
      cVar10 = sqlite3AffinityType(*(undefined8 *)(local_168 + 8),0);
      sqlite3VdbeAddOp3(plVar36,0x56,param_3,(int)cVar10,0);
      goto LAB_004745b0;
    case 0x2b:
    case 0x2c:
    case 0x66:
    case 0x67:
    case 0x68:
    case 0x69:
    case 0x6a:
    case 0x6b:
    case 0x6c:
    case 0x6d:
    case 0x6e:
    case 0x6f:
      uVar15 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(local_168 + 0x10),&local_d0);
      uVar14 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(local_168 + 0x18),&local_cc);
      sqlite3VdbeAddOp3(plVar36,bVar41,uVar14,uVar15,param_3);
      break;
    case 0x2d:
    case 0xaa:
      cVar10 = -0x80;
      if (bVar41 == 0x2d) {
        bVar41 = 0x35;
      }
      else {
        bVar41 = 0x34;
      }
      goto LAB_004745e8;
    case 0x30:
      exprCodeBetween(param_1,local_168,param_3,0,0);
      goto LAB_004745b0;
    case 0x31:
      iVar18 = *(int *)((long)param_1 + 0x44);
      uVar13 = iVar18 - 2;
      *(uint *)((long)param_1 + 0x44) = uVar13;
      sqlite3VdbeAddOp3(plVar36,0x49,0,param_3,0);
      sqlite3ExprCodeIN(param_1,local_168,iVar18 + -1,uVar13);
      sqlite3VdbeAddOp3(plVar36,0x46,1,param_3,0);
      lVar21 = plVar36[3];
      if (*(int *)(lVar21 + 0x44) + *(int *)(lVar21 + 0x48) < 0) {
        resizeResolveLabel(lVar21,plVar36);
      }
      else {
        *(int *)(*(long *)(lVar21 + 0x50) + (long)-iVar18 * 4) = (int)plVar36[0x13];
      }
      uVar13 = ~uVar13;
      sqlite3VdbeAddOp3(plVar36,0x54,param_3,0,0);
      lVar21 = plVar36[3];
      if (*(int *)(lVar21 + 0x44) + *(int *)(lVar21 + 0x48) < 0) goto LAB_004755fd;
      *(int *)(*(long *)(lVar21 + 0x50) + (long)(int)uVar13 * 4) = (int)plVar36[0x13];
      goto LAB_004745b0;
    case 0x32:
    case 0x33:
      sqlite3VdbeAddOp3(plVar36,0x46,1,param_3,0);
      uVar15 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(local_168 + 0x10),&local_d0);
      iVar18 = (int)plVar36[0x13];
      if (iVar18 < *(int *)((long)plVar36 + 0x9c)) {
        *(int *)(plVar36 + 0x13) = iVar18 + 1;
        lVar23 = (long)iVar18;
        lVar21 = plVar36[0x12];
        *(byte *)(lVar21 + lVar23 * 0x18) = bVar41;
        *(undefined2 *)(lVar21 + 2 + lVar23 * 0x18) = 0;
        *(undefined4 *)(lVar21 + 4 + lVar23 * 0x18) = uVar15;
        *(undefined8 *)(lVar21 + 8 + lVar23 * 0x18) = 0;
        *(undefined8 *)(lVar21 + 0x10 + lVar23 * 0x18) = 0;
        *(undefined1 *)(lVar21 + 1 + lVar23 * 0x18) = 0;
      }
      else {
        iVar18 = growOp3(plVar36,bVar41,uVar15,0,0);
      }
      sqlite3VdbeAddOp3(plVar36,0x46,0,param_3,0);
      if (iVar18 < 0) {
        iVar18 = (int)plVar36[0x13] + -1;
      }
      puVar32 = &dummy_68;
      if (*(char *)(*plVar36 + 99) == '\0') {
        puVar32 = (undefined1 *)(plVar36[0x12] + (long)iVar18 * 0x18);
      }
      *(int *)(puVar32 + 8) = (int)plVar36[0x13];
      iVar18 = local_d0;
      goto LAB_00474804;
    case 0x34:
    case 0x35:
    case 0x36:
    case 0x37:
    case 0x38:
    case 0x39:
      cVar10 = '\0';
LAB_004745e8:
      pcVar20 = *(char **)(local_168 + 0x10);
      cVar1 = *pcVar20;
      cVar31 = cVar1;
      if (cVar1 == -0x51) {
        cVar31 = pcVar20[2];
      }
      if (cVar31 == -0x50) {
        iVar18 = **(int **)(pcVar20 + 0x20);
joined_r0x00475440:
        if (1 < iVar18) {
          pcVar4 = *(char **)(local_168 + 0x18);
          iVar38 = *(int *)((long)param_1 + 0x44);
          iVar43 = iVar38 + -1;
          *(int *)((long)param_1 + 0x44) = iVar43;
          if ((int)param_1[6] != 0) goto LAB_004745b0;
          cVar31 = *pcVar4;
          cVar28 = cVar31;
          if (cVar31 == -0x51) {
            cVar28 = pcVar4[2];
          }
          if (cVar28 == -0x50) {
            iVar19 = **(int **)(pcVar4 + 0x20);
LAB_004756de:
            bVar46 = local_168[5];
            if (iVar18 == iVar19) {
              bVar45 = 0x38;
              if (bVar41 != 0x37) {
                bVar29 = 0x35;
                if (0x34 < bVar41) {
                  bVar29 = bVar41;
                }
                bVar45 = 0x36;
                if (bVar41 != 0x39) {
                  bVar45 = bVar29;
                }
              }
              uVar15 = 0;
              if (cVar1 == -0x77) {
                uVar15 = sqlite3CodeSubselect(param_1,pcVar20);
                cVar31 = *pcVar4;
              }
              uVar14 = 0;
              if (cVar31 == -0x77) {
                uVar14 = sqlite3CodeSubselect(param_1,pcVar4);
              }
              iVar42 = 0;
              sqlite3VdbeAddOp3(plVar36,0x46,1,param_3,0);
              iVar19 = 0;
              goto LAB_00475834;
            }
          }
          else if (cVar28 == -0x77) {
            iVar19 = **(int **)(*(long *)(pcVar4 + 0x20) + 0x20);
            goto LAB_004756de;
          }
switchD_0047452f_caseD_b0:
          sqlite3ErrorMsg(param_1,"row value misused");
          goto LAB_004745b0;
        }
      }
      else if (cVar31 == -0x77) {
        iVar18 = **(int **)(*(long *)(pcVar20 + 0x20) + 0x20);
        goto joined_r0x00475440;
      }
      uVar15 = sqlite3ExprCodeTemp(param_1,pcVar20,&local_d0);
      uVar14 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(local_168 + 0x18),&local_cc);
      sqlite3VdbeAddOp3(plVar36,0x46,1,param_3,0);
      if ((int)param_1[6] == 0) {
        codeCompare_part_0_isra_0
                  (param_1,pcVar20,*(undefined8 *)(local_168 + 0x18),bVar41,uVar15,uVar14,
                   (int)plVar36[0x13] + 2,cVar10,local_168[5] >> 1 & 1);
      }
      if (cVar10 == -0x80) {
        sqlite3VdbeAddOp3(plVar36,0x46,0,param_3,0);
      }
      else {
        sqlite3VdbeAddOp3(plVar36,0x5a,uVar15,param_3,uVar14);
      }
      break;
    case 0x47:
      if (param_1[0x15] == 0) {
        if (*(char *)((long)param_1 + 0x1e) == '\0') {
          sqlite3ErrorMsg(param_1,"RAISE() may only be used within a trigger-program");
          goto LAB_00475f40;
        }
        uVar25 = *(undefined8 *)(local_168 + 8);
        bVar46 = local_168[1];
        if (bVar46 == 2) {
          if (param_1[0x14] == 0) {
            *(undefined1 *)((long)param_1 + 0x21) = 1;
            iVar18 = 2;
            uVar25 = *(undefined8 *)(local_168 + 8);
            uVar37 = 1;
          }
          else {
            *(undefined1 *)(param_1[0x14] + 0x21) = 1;
            iVar18 = 2;
            uVar37 = 1;
          }
        }
        else {
          iVar18 = (int)(char)bVar46;
          uVar37 = 1;
          if (bVar46 == 4) goto LAB_00475548;
        }
      }
      else {
        uVar25 = *(undefined8 *)(local_168 + 8);
        bVar46 = local_168[1];
        if (bVar46 == 2) {
          if (param_1[0x14] == 0) {
            *(undefined1 *)((long)param_1 + 0x21) = 1;
            iVar18 = 2;
            uVar25 = *(undefined8 *)(local_168 + 8);
            uVar37 = 0x713;
          }
          else {
            *(undefined1 *)(param_1[0x14] + 0x21) = 1;
            iVar18 = 2;
            uVar37 = 0x713;
          }
        }
        else {
          if (bVar46 == 4) {
LAB_00475548:
            sqlite3VdbeAddOp4(plVar36,0x45,0,4,0,uVar25,0);
            goto LAB_004745b0;
          }
          iVar18 = (int)(char)bVar46;
          uVar37 = 0x713;
        }
      }
      sqlite3HaltConstraint(param_1,uVar37,iVar18,uVar25,0,0);
      goto LAB_004745b0;
    case 0x4d:
      lVar21 = *(long *)(local_168 + 0x40);
      sVar12 = *(short *)(local_168 + 0x30);
      iVar18 = (*(short *)(lVar21 + 0x36) + 1) * *(int *)(local_168 + 0x2c);
      if ((*(byte *)(lVar21 + 0x30) & 0x20) == 0) {
        sqlite3VdbeAddOp3(plVar36,0x9b,sVar12 + 1 + iVar18,param_3,0);
        if (sVar12 < 0) goto LAB_004745b0;
      }
      else {
        if (sVar12 < 0) {
          sqlite3VdbeAddOp3(plVar36,0x9b,sVar12 + 1 + iVar18,param_3,0);
          goto LAB_004745b0;
        }
        sVar11 = sqlite3TableColumnToStorage_part_0(lVar21);
        sqlite3VdbeAddOp3(plVar36,0x9b,iVar18 + 1 + (int)sVar11,param_3,0);
      }
      bVar46 = *(byte *)((long)sVar12 * 0x10 + *(long *)(lVar21 + 8) + 9);
      goto joined_r0x00474b7f;
    case 0x70:
    case 0xad:
    case 0xb4:
      goto switchD_0047452f_caseD_70;
    case 0x74:
      sqlite3VdbeLoadString(plVar36,param_3,*(undefined8 *)(local_168 + 8));
      goto LAB_004745b0;
    case 0x98:
      pcVar20 = *(char **)(local_168 + 8);
      if (pcVar20 != (char *)0x0) {
        sVar24 = strlen(pcVar20);
        sqlite3AtoF(pcVar20,local_b8,(uint)sVar24 & 0x3fffffff,1);
        sqlite3VdbeAddOp4Dup8_constprop_0_isra_0(plVar36,0x98,param_3,local_b8,0xfffffff3);
      }
      goto LAB_004745b0;
    case 0x99:
      lVar21 = *(long *)(local_168 + 8);
      sVar24 = strlen((char *)(lVar21 + 2));
      iVar18 = ((uint)sVar24 & 0x3fffffff) - 1;
      uVar25 = sqlite3HexToBlob(*plVar36,lVar21 + 2,iVar18);
      sqlite3VdbeAddOp4(plVar36,0x4b,iVar18 / 2,param_3,0,uVar25,0xfffffffffffffff9);
      goto LAB_004745b0;
    case 0x9a:
      codeInteger(param_1,local_168,0,param_3);
      goto LAB_004745b0;
    case 0x9b:
      sqlite3VdbeAddOp3(plVar36,0x4c,(int)*(short *)(local_168 + 0x30),param_3,0);
      if (*(char *)(*(long *)(local_168 + 8) + 1) == '\0') goto LAB_004745b0;
      puVar39 = (undefined4 *)param_1[0x24];
      if (puVar39 == (undefined4 *)0x0) goto LAB_00475bfd;
      iVar18 = 2;
      goto LAB_00474bec;
    case 0x9c:
      iVar43 = *(int *)((long)param_1 + 0x44);
      puVar5 = *(uint **)(local_168 + 0x20);
      lVar21 = *param_1;
      lVar23 = *(long *)(local_168 + 0x10);
      iVar18 = iVar43 + -1;
      uVar13 = *puVar5;
      *(int *)((long)param_1 + 0x44) = iVar18;
      if (lVar23 == 0) {
        puVar26 = (undefined1 *)0x0;
        puVar32 = (undefined1 *)0x0;
        goto LAB_0047526e;
      }
      puVar26 = (undefined1 *)exprDup(lVar21,lVar23,0,0);
      if (*(char *)(lVar21 + 99) == '\0') {
        uVar15 = exprCodeVector(param_1,puVar26,&local_d0);
        puVar32 = puVar26;
        goto joined_r0x00475b43;
      }
      if (puVar26 != (undefined1 *)0x0) {
        sqlite3ExprDeleteNN(lVar21,puVar26);
      }
      goto LAB_004745b0;
    case 0xa6:
switchD_0047452f_caseD_a6:
      if ((local_168[4] & 8) != 0) {
        uVar13 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(local_168 + 0x10),param_3);
        uVar27 = (ulong)uVar13;
        lVar21 = *(long *)(local_168 + 0x40);
        if (lVar21 == 0) {
          bVar46 = local_168[1];
LAB_00474ae1:
          if ((char)bVar46 < 0x42) goto LAB_004745b3;
          lVar21 = (long)((char)bVar46 * 2 + -0x84);
        }
        else {
          sVar12 = *(short *)(local_168 + 0x30);
          if ((-1 < sVar12) && (sVar12 < *(short *)(lVar21 + 0x36))) {
            bVar46 = *(byte *)((long)sVar12 * 0x10 + *(long *)(lVar21 + 8) + 9);
            goto LAB_00474ae1;
          }
          lVar21 = 4;
        }
        sqlite3VdbeAddOp4(plVar36,0x5e,uVar27,1,0,(long)&zAff_65 + lVar21,0xffffffffffffffff);
        goto LAB_004745b3;
      }
      iVar18 = *(int *)(local_168 + 0x2c);
      sVar12 = *(short *)(local_168 + 0x30);
      lVar21 = *(long *)(local_168 + 0x40);
      if (iVar18 < 0) {
        uVar13 = *(uint *)(param_1 + 8);
        iVar18 = uVar13 - 1;
        if (-1 < (int)uVar13) goto LAB_00474702;
        if (sVar12 < 0) {
          uVar27 = (ulong)~uVar13;
        }
        else {
          puVar33 = (undefined8 *)((long)sVar12 * 0x10 + *(long *)(lVar21 + 8));
          if ((*(byte *)(lVar21 + 0x30) & 0x20) != 0) {
            sVar12 = sqlite3TableColumnToStorage_part_0(lVar21,(int)sVar12);
          }
          uVar3 = *(ushort *)((long)puVar33 + 0xe);
          uVar27 = (ulong)((int)sVar12 - uVar13);
          if ((uVar3 & 0x60) == 0) {
            if (*(char *)((long)puVar33 + 9) == 'E') {
              sqlite3VdbeAddOp3(plVar36,0x4f,uVar27,param_3,0);
              goto LAB_00474776;
            }
          }
          else {
            if ((uVar3 & 0x100) != 0) {
              sqlite3ErrorMsg(param_1,"generated column loop on \"%s\"",*puVar33);
              goto LAB_00475f40;
            }
            uVar30 = uVar3 | 0x100;
            *(ushort *)((long)puVar33 + 0xe) = uVar30;
            if ((uVar3 & 0x80) != 0) {
              sqlite3ExprCodeGeneratedColumn(param_1,lVar21,puVar33,uVar27);
              uVar30 = *(ushort *)((long)puVar33 + 0xe);
            }
            *(ushort *)((long)puVar33 + 0xe) = uVar30 & 0xfe7f;
          }
        }
        goto LAB_004745b3;
      }
LAB_00474702:
      bVar46 = local_168[2];
      sqlite3ExprCodeGetColumnOfTable(plVar36,lVar21,iVar18,(int)sVar12,param_3);
      if (bVar46 != 0) {
        plVar22 = (long *)param_1[2];
        pcVar20 = &dummy_68;
        if (*(char *)(*plVar22 + 99) == '\0') {
          pcVar20 = (char *)(plVar22[0x12] + (long)((int)plVar22[0x13] + -1) * 0x18);
        }
        if (*pcVar20 == '\\') {
          *(ushort *)(pcVar20 + 2) = (ushort)bVar46;
        }
      }
      if (*(long *)(local_168 + 0x40) == 0) {
        bVar46 = local_168[1];
        goto joined_r0x00474b7f;
      }
      goto LAB_004745b0;
    case 0xa7:
      lVar21 = *(long *)(local_168 + 0x38);
      if (lVar21 != 0) {
        sVar12 = *(short *)(local_168 + 0x32);
        if ((-1 < sVar12) && ((int)sVar12 < *(int *)(lVar21 + 0x38))) {
          uVar27 = (ulong)*(uint *)((long)sVar12 * 0x20 + *(long *)(lVar21 + 0x30) + 0x10);
          goto LAB_004745b3;
        }
      }
      sqlite3ErrorMsg(param_1,"misuse of aggregate: %s()",*(undefined8 *)(local_168 + 8));
      goto LAB_004745b0;
    case 0xa8:
      pcVar20 = *(char **)(local_168 + 0x38);
      plVar22 = (long *)((long)*(short *)(local_168 + 0x32) * 0x20 + *(long *)(pcVar20 + 0x20));
      if (*pcVar20 == '\0') {
        uVar27 = (ulong)*(uint *)((long)plVar22 + 0x14);
        goto LAB_004745b3;
      }
      if (pcVar20[1] == '\0') goto switchD_0047452f_caseD_a6;
      lVar21 = *plVar22;
      sqlite3VdbeAddOp3(plVar36,0x5c,*(undefined4 *)(pcVar20 + 8),
                        (int)*(short *)((long)plVar22 + 0x1a),param_3);
      if (-1 < (short)plVar22[3]) {
        bVar46 = *(byte *)((long)(short)plVar22[3] * 0x10 + *(long *)(lVar21 + 8) + 9);
joined_r0x00474b7f:
        if (bVar46 == 0x45) {
LAB_00474776:
          sqlite3VdbeAddOp3(plVar36,0x55,param_3,0,0);
        }
      }
      goto LAB_004745b0;
    case 0xa9:
      goto switchD_0047452f_caseD_a9;
    case 0xab:
      goto switchD_0047452f_caseD_ab;
    case 0xac:
      pcVar20 = *(char **)(local_168 + 0x10);
      if (*pcVar20 == -0x66) {
        codeInteger(param_1,pcVar20,1,param_3);
        goto LAB_004745b0;
      }
      if (*pcVar20 == -0x68) {
        if (*(long *)(pcVar20 + 8) != 0) {
          codeReal_part_0(plVar36,*(long *)(pcVar20 + 8),1,param_3);
        }
        goto LAB_004745b0;
      }
      local_b8[0] = 0x9a;
      auVar9 = local_b8;
      local_b8._12_4_ = auVar8._12_4_;
      local_b8._0_4_ = auVar9._0_4_;
      local_b8._4_8_ = 0x4400;
      uVar15 = sqlite3ExprCodeTemp(param_1,local_b8,&local_d0);
      uVar14 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(local_168 + 0x10),&local_cc);
      sqlite3VdbeAddOp3(plVar36,0x6b,uVar14,uVar15,param_3);
      break;
    case 0xae:
      uVar15 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(local_168 + 0x10),&local_d0);
      lVar21 = *(long *)(local_168 + 0x18);
      goto joined_r0x00474d73;
    case 0xaf:
      uVar27 = (ulong)*(uint *)(local_168 + 0x2c);
      goto LAB_004745b3;
    case 0xb0:
      goto switchD_0047452f_caseD_b0;
    case 0xb1:
      pcVar20 = *(char **)(local_168 + 0x10);
      if (*(int *)(pcVar20 + 0x2c) == 0) {
        uVar15 = sqlite3CodeSubselect(param_1,pcVar20);
        *(undefined4 *)(pcVar20 + 0x2c) = uVar15;
        pcVar20 = *(char **)(local_168 + 0x10);
      }
      cVar10 = *pcVar20;
      if (cVar10 == -0x51) {
        cVar10 = pcVar20[2];
      }
      if (cVar10 == -0x50) {
        iVar18 = **(int **)(pcVar20 + 0x20);
      }
      else {
        iVar18 = 1;
        if (cVar10 == -0x77) {
          iVar18 = **(int **)(*(long *)(pcVar20 + 0x20) + 0x20);
        }
      }
      if (*(int *)(local_168 + 0x2c) != iVar18) {
        sqlite3ErrorMsg(param_1,"%d columns assigned %d values");
        pcVar20 = *(char **)(local_168 + 0x10);
      }
      uVar27 = (ulong)(uint)((int)*(short *)(local_168 + 0x30) + *(int *)(pcVar20 + 0x2c));
      goto LAB_004745b3;
    case 0xb2:
      uVar2 = *(undefined1 *)((long)param_1 + 0x23);
      uVar15 = *(undefined4 *)(local_168 + 0x2c);
      iVar18 = (int)plVar36[0x13];
      if (iVar18 < *(int *)((long)plVar36 + 0x9c)) {
        *(int *)(plVar36 + 0x13) = iVar18 + 1;
        lVar23 = (long)iVar18;
        lVar21 = plVar36[0x12];
        *(undefined4 *)(lVar21 + 4 + lVar23 * 0x18) = uVar15;
        *(undefined8 *)(lVar21 + 8 + lVar23 * 0x18) = 0;
        *(undefined8 *)(lVar21 + 0x10 + lVar23 * 0x18) = 0;
        *(undefined4 *)(lVar21 + lVar23 * 0x18) = 0x16;
      }
      else {
        iVar18 = growOp3(plVar36,0x16,uVar15,0,0);
      }
      *(undefined1 *)((long)param_1 + 0x23) = 0;
      uVar13 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(local_168 + 0x10),param_3);
      *(undefined1 *)((long)param_1 + 0x23) = uVar2;
      uVar27 = (ulong)uVar13;
      iVar43 = (int)plVar36[0x13];
      if (iVar18 < 0) {
        iVar18 = iVar43 + -1;
      }
      if (*(char *)(*plVar36 + 99) == '\0') {
        puVar32 = (undefined1 *)(plVar36[0x12] + (long)iVar18 * 0x18);
        *(int *)(puVar32 + 8) = iVar43;
      }
      else {
        puVar32 = &dummy_68;
        DAT_004db508 = iVar43;
      }
      *(uint *)(puVar32 + 0xc) = uVar13;
      goto LAB_004745b3;
    }
    iVar18 = local_cc;
    if (local_d0 == 0) goto LAB_00474804;
    bVar46 = *(byte *)((long)param_1 + 0x1f);
    if (7 < bVar46) goto LAB_004745b0;
    *(byte *)((long)param_1 + 0x1f) = bVar46 + 1;
    *(int *)((long)param_1 + (ulong)bVar46 * 4 + 200) = local_d0;
    iVar18 = local_cc;
    goto LAB_00474804;
  }
  goto switchD_0047452f_caseD_15;
joined_r0x00474d73:
  if (lVar21 == 0) goto sqlite3ExprCodeTarget_cold;
  if ((*(byte *)(lVar21 + 5) & 0x10) == 0) {
    cVar10 = *(char *)(*(long *)(lVar21 + 8) + 4);
    sqlite3VdbeAddOp4Int
              (plVar36,0x59,uVar15,param_3,cVar10 != '\0',(local_168[2] == 0x2d) != (cVar10 == '\0')
              );
    iVar18 = local_d0;
    goto LAB_00474804;
  }
  lVar21 = *(long *)(lVar21 + 0x10);
  goto joined_r0x00474d73;
switchD_0047452f_caseD_ab:
  if ((local_168[7] & 1) != 0) {
    uVar27 = (ulong)*(uint *)(*(long *)(local_168 + 0x40) + 0x60);
    goto LAB_004745b3;
  }
  lVar21 = *param_1;
  uVar2 = *(undefined1 *)(lVar21 + 0x60);
  if (*(char *)((long)param_1 + 0x23) != '\0') {
    local_b8._8_8_ = exprNodeIsConstant;
    auStack_a8._0_8_ = sqlite3SelectWalkFail;
    local_98._4_2_ = 2;
    auVar8 = local_98;
    local_98._12_4_ = auVar9._12_4_;
    local_98._0_8_ = auVar8._0_8_;
    local_98._8_4_ = 0;
    walkExpr(local_b8,local_168);
    if (local_98._4_2_ != 0) {
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        uVar27 = sqlite3ExprCodeRunJustOnce(param_1,local_168,0xffffffff,uVar2);
        return uVar27;
      }
      goto LAB_004762e3;
    }
  }
  piVar40 = *(int **)(local_168 + 0x20);
  iVar18 = 0;
  if (piVar40 != (int *)0x0) {
    iVar18 = *piVar40;
  }
  uVar25 = *(undefined8 *)(local_168 + 8);
  lVar23 = sqlite3FindFunction(lVar21);
  if ((lVar23 == 0) || (*(long *)(lVar23 + 0x20) != 0)) {
    sqlite3ErrorMsg(param_1,"unknown function: %s()",uVar25);
    goto LAB_004745b0;
  }
  uVar13 = *(uint *)(lVar23 + 4);
  if ((uVar13 & 0x400000) == 0) {
    if ((((uVar13 & 0x280000) != 0) && ((local_168[7] & 0x40) != 0)) &&
       (((uVar13 & 0x80000) != 0 || ((*(byte *)(*param_1 + 0x30) & 0x80) == 0)))) {
      sqlite3ErrorMsg(param_1,"unsafe use of %s()",*(undefined8 *)(lVar23 + 0x38));
    }
    if (0 < iVar18) {
      plVar22 = (long *)(piVar40 + 2);
      uVar13 = 0;
      iVar43 = 0;
      local_170 = 0;
      goto LAB_00475cf2;
    }
    local_170 = 0;
    if (piVar40 != (int *)0x0) goto LAB_0047626e;
    if ((*(uint *)(lVar23 + 4) & 0x20) != 0) {
      uVar13 = 0;
      iVar43 = 0;
      goto LAB_004762b9;
    }
    iVar43 = 0;
    uVar13 = 0;
    goto LAB_00475e71;
  }
  plVar36 = (long *)param_1[2];
  switch(*(ulong *)(lVar23 + 8) & 0xffffffff) {
  case 0:
    iVar18 = *(int *)((long)param_1 + 0x44);
    iVar43 = *piVar40;
    iVar38 = iVar18 + -1;
    *(int *)((long)param_1 + 0x44) = iVar38;
    if (plVar36 != (long *)0x0) {
      sqlite3ExprCode_part_0(param_1,*(undefined8 *)(piVar40 + 2),param_3);
    }
    if (1 < iVar43) {
      piVar44 = piVar40 + 8;
      do {
        sqlite3VdbeAddOp3(plVar36,0x33,param_3,iVar38,0);
        if (param_1[2] != 0) {
          sqlite3ExprCode_part_0(param_1,*(undefined8 *)piVar44,param_3);
        }
        piVar44 = piVar44 + 6;
      } while (piVar40 + (ulong)(iVar43 - 2) * 6 + 0xe != piVar44);
    }
    setDoNotMergeFlagOnCopy(plVar36);
    lVar21 = plVar36[3];
    uVar13 = -iVar18;
    if (*(int *)(lVar21 + 0x44) + *(int *)(lVar21 + 0x48) < 0) {
LAB_004755fd:
      resizeResolveLabel(lVar21,plVar36,uVar13);
    }
    else {
      *(int *)(*(long *)(lVar21 + 0x50) + (long)(int)uVar13 * 4) = (int)plVar36[0x13];
    }
    goto LAB_004745b0;
  case 1:
    if (**(char **)(piVar40 + 8) != -0x5a) goto switchD_0047452f_caseD_15;
    uVar15 = sqlite3ExprImpliesNonNullRow
                       (*(undefined8 *)(piVar40 + 2),*(undefined4 *)(*(char **)(piVar40 + 8) + 0x2c)
                       );
    break;
  case 2:
    uVar15 = sqlite3ExprImpliesExpr
                       (param_1,*(undefined8 *)(piVar40 + 2),*(undefined8 *)(piVar40 + 8),0xffffffff
                       );
    break;
  case 3:
    lVar21 = *(long *)(piVar40 + 2);
    lVar23 = *(long *)(piVar40 + 8);
    if ((lVar21 == 0) || (lVar23 == 0)) {
      uVar13 = (uint)(lVar23 != lVar21) * 2;
    }
    else {
      uVar13 = sqlite3ExprCompare_part_0(0,lVar21,lVar23,0xffffffff);
    }
    goto LAB_00474561;
  case 4:
    local_68[0] = "blob";
    local_68[1] = "text";
    local_48 = &DAT_004b7e59;
    local_68[2] = "numeric";
    local_68[3] = "integer";
    cVar10 = sqlite3ExprAffinity(*(undefined8 *)(piVar40 + 2));
    if (cVar10 < 'A') {
      pcVar20 = "none";
    }
    else {
      pcVar20 = local_68[cVar10 + -0x41];
    }
    sqlite3VdbeLoadString(plVar36,param_3,pcVar20);
    goto LAB_004745b0;
  case 5:
    puVar39 = (undefined4 *)local_b8;
    for (lVar21 = 0x12; lVar21 != 0; lVar21 = lVar21 + -1) {
      *puVar39 = 0;
      puVar39 = puVar39 + (ulong)bVar46 * -2 + 1;
    }
    local_b8[0] = 0x9c;
    local_98._0_8_ = piVar40;
    uVar13 = sqlite3ExprCodeTarget(param_1,local_b8,param_3);
    uVar27 = (ulong)uVar13;
    goto LAB_004745b3;
  default:
    param_2 = *(byte **)(piVar40 + 2);
    goto LAB_004744f7;
  }
  sqlite3VdbeAddOp3(plVar36,0x46,uVar15,param_3,0);
  goto LAB_004745b0;
LAB_00475cf2:
  do {
    auVar8 = local_98;
    if (iVar43 < 0x20) {
      local_b8._8_8_ = exprNodeIsConstant;
      auStack_a8._0_8_ = sqlite3SelectWalkFail;
      local_98._4_2_ = 1;
      auVar9 = local_98;
      local_98._12_4_ = auVar8._12_4_;
      local_98._0_8_ = auVar9._0_8_;
      local_98._8_4_ = 0;
      if (*plVar22 != 0) {
        walkExpr(local_b8);
        if (local_98._4_2_ == 0) goto LAB_00475cd0;
      }
      uVar13 = uVar13 | 1 << ((byte)iVar43 & 0x1f);
    }
LAB_00475cd0:
    if (((*(byte *)(lVar23 + 4) & 0x20) != 0) && (local_170 == 0)) {
      local_170 = sqlite3ExprCollSeq(param_1,*plVar22);
    }
    iVar43 = iVar43 + 1;
    plVar22 = plVar22 + 3;
  } while (iVar18 != iVar43);
  if (piVar40 == (int *)0x0) {
    iVar43 = 0;
    if (iVar18 != 1) goto LAB_00475fb2;
LAB_00475fbd:
    uVar25 = *(undefined8 *)(piVar40 + 2);
LAB_00475fc6:
    lVar23 = sqlite3VtabOverloadFunction(lVar21,lVar23,iVar18,uVar25);
  }
  else {
    if (uVar13 == 0) {
LAB_0047626e:
      uVar13 = 0;
      iVar43 = sqlite3GetTempRange(param_1,iVar18);
    }
    else {
      iVar43 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = (int)param_1[7] + iVar18;
    }
    if (((*(uint *)(lVar23 + 4) & 0xc0) != 0) && ((**(char **)(piVar40 + 2) + 0x5aU & 0xfd) == 0)) {
      (*(char **)(piVar40 + 2))[2] = (byte)*(uint *)(lVar23 + 4) & 0xc0;
    }
    sqlite3ExprCodeExprList_isra_0(param_1,piVar40,iVar43,0,3);
    if (1 < iVar18) {
LAB_00475fb2:
      if ((local_168[4] & 0x80) == 0) goto LAB_00475fbd;
      uVar25 = *(undefined8 *)(piVar40 + 8);
      goto LAB_00475fc6;
    }
    if (iVar18 == 1) goto LAB_00475fbd;
  }
  if ((*(byte *)(lVar23 + 4) & 0x20) != 0) {
    if (local_170 == 0) {
LAB_004762b9:
      local_170 = *(long *)(lVar21 + 0x10);
    }
    sqlite3VdbeAddOp4(plVar36,0x53,0,0,0,local_170,0xfffffffffffffffe);
  }
LAB_00475e71:
  sqlite3VdbeAddFunctionCall_isra_0(param_1,uVar13,iVar43,param_3,iVar18,lVar23,local_168[2]);
  if ((iVar18 != 0) && (uVar13 == 0)) {
    sqlite3ReleaseTempRange(param_1,iVar43,iVar18);
  }
  goto LAB_004745b0;
switchD_0047452f_caseD_a9:
  if ((local_168[5] & 0x10) != 0) goto LAB_00474540;
  uVar13 = (uint)(*(char *)(*(long *)(local_168 + 8) + 4) == '\0');
LAB_00474561:
  sqlite3VdbeAddOp3(plVar36,0x46,uVar13,param_3,0);
  goto LAB_004745b0;
LAB_00474540:
  local_168 = *(byte **)(local_168 + 0x10);
  if (local_168 == (byte *)0x0) {
sqlite3ExprCodeTarget_cold:
                    /* WARNING: Does not return */
    pcVar7 = (code *)invalidInstructionException();
    (*pcVar7)();
  }
  goto switchD_0047452f_caseD_a9;
joined_r0x00475b43:
  if (puVar32 != (undefined1 *)0x0) {
    if ((*(uint *)(puVar32 + 4) & 0x41000) == 0) {
      uVar2 = *puVar32;
      *(uint *)(puVar32 + 4) = *(uint *)(puVar32 + 4) & 0xffffefff;
      *puVar32 = 0xaf;
      puVar32[2] = uVar2;
      *(undefined4 *)(puVar32 + 0x2c) = uVar15;
      goto LAB_00475b89;
    }
    if ((*(uint *)(puVar32 + 4) & 0x40000) == 0) {
      puVar32 = *(undefined1 **)(puVar32 + 0x10);
    }
    else {
      puVar32 = *(undefined1 **)(*(long *)(puVar32 + 0x20) + 8);
    }
    goto joined_r0x00475b43;
  }
LAB_00475b89:
  puVar32 = local_b8;
  local_78 = 0;
  local_b8._1_15_ = SUB1615((undefined1  [16])0x0,1);
  local_b8[0] = 0x35;
  auStack_a8._8_8_ = 0;
  auStack_a8._0_8_ = puVar26;
  local_98 = (undefined1  [16])0x0;
  local_88 = (undefined1  [16])0x0;
LAB_0047526e:
  local_d0 = 0;
  if (0 < (int)(uVar13 - 1)) {
    puVar35 = puVar5 + 2;
    do {
      if (lVar23 == 0) {
        puVar32 = *(undefined1 **)puVar35;
      }
      else {
        auStack_a8._8_8_ = *(undefined1 **)puVar35;
      }
      iVar19 = *(int *)((long)param_1 + 0x44);
      iVar38 = iVar19 + -1;
      *(int *)((long)param_1 + 0x44) = iVar38;
      sqlite3ExprIfFalse(param_1,puVar32,iVar38,0x10);
      if (param_1[2] != 0) {
        sqlite3ExprCode_part_0(param_1,*(long *)(puVar35 + 6),param_3);
      }
      iVar19 = -iVar19;
      sqlite3VdbeGoto_isra_0(plVar36,iVar18);
      lVar6 = plVar36[3];
      if (*(int *)(lVar6 + 0x44) + *(int *)(lVar6 + 0x48) < 0) {
        resizeResolveLabel(lVar6,plVar36,iVar19);
      }
      else {
        *(int *)(*(long *)(lVar6 + 0x50) + (long)iVar19 * 4) = (int)plVar36[0x13];
      }
      puVar35 = puVar35 + 0xc;
    } while (puVar5 + (ulong)((uVar13 >> 1) - 1) * 0xc + 0xe != puVar35);
  }
  if ((uVar13 & 1) == 0) {
    sqlite3VdbeAddOp3(plVar36,0x49,0,param_3,0);
  }
  else if (param_1[2] != 0) {
    sqlite3ExprCode_part_0
              (param_1,*(undefined8 *)(puVar5 + (long)(int)(uVar13 - 1) * 6 + 2),param_3);
  }
  if (puVar26 != (undefined1 *)0x0) {
    sqlite3ExprDeleteNN(lVar21,puVar26);
  }
  setDoNotMergeFlagOnCopy(plVar36);
  lVar21 = plVar36[3];
  if (*(int *)(lVar21 + 0x44) + *(int *)(lVar21 + 0x48) < 0) {
    resizeResolveLabel(lVar21,plVar36);
    iVar18 = local_d0;
  }
  else {
    *(int *)(*(long *)(lVar21 + 0x50) + (long)-iVar43 * 4) = (int)plVar36[0x13];
    iVar18 = local_d0;
  }
LAB_00474804:
  if (iVar18 != 0) {
    bVar46 = *(byte *)((long)param_1 + 0x1f);
    if (bVar46 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar46 + 1;
      *(int *)((long)param_1 + (ulong)bVar46 * 4 + 200) = iVar18;
    }
  }
  goto LAB_004745b0;
switchD_0047452f_caseD_70:
  local_168 = *(byte **)(local_168 + 0x10);
  if (local_168 == (byte *)0x0) goto switchD_0047452f_caseD_15;
  goto LAB_00474512;
LAB_00475834:
  local_c8 = 0;
  local_c4 = 0;
  local_c0 = 0;
  auVar8._8_8_ = 0;
  auVar8._0_8_ = local_b8._8_8_;
  local_b8 = auVar8 << 0x40;
  if (iVar19 != 0) {
    if (iVar19 < 0) {
      iVar19 = (int)plVar36[0x13] + -1;
    }
    puVar32 = &dummy_68;
    if (*(char *)(*plVar36 + 99) == '\0') {
      puVar32 = (undefined1 *)(plVar36[0x12] + (long)iVar19 * 0x18);
    }
    *(int *)(puVar32 + 8) = (int)plVar36[0x13];
  }
  uVar16 = exprVectorRegister_constprop_0(param_1,pcVar20,iVar42,uVar15,&local_c0,&local_c8);
  uVar17 = exprVectorRegister_constprop_0(param_1,pcVar4,iVar42,uVar14,local_b8,&local_c4);
  iVar19 = (int)plVar36[0x13];
  if ((int)param_1[6] == 0) {
    codeCompare_part_0_isra_0
              (param_1,local_c0,local_b8._0_8_,bVar45,uVar16,uVar17,iVar43,cVar10,bVar46 >> 1 & 1);
  }
  if (local_c8 == 0) {
LAB_0047592f:
    if (local_c4 != 0) {
      bVar29 = *(byte *)((long)param_1 + 0x1f);
      if (bVar29 < 8) {
        *(byte *)((long)param_1 + 0x1f) = bVar29 + 1;
        *(int *)((long)param_1 + (ulong)bVar29 * 4 + 200) = local_c4;
      }
    }
  }
  else {
    bVar29 = *(byte *)((long)param_1 + 0x1f);
    if (bVar29 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar29 + 1;
      *(int *)((long)param_1 + (ulong)bVar29 * 4 + 200) = local_c8;
      goto LAB_0047592f;
    }
  }
  if (((bVar45 - 0x36 & 0xfd) == 0) && (iVar42 < iVar18 + -1)) {
    iVar19 = (int)plVar36[0x13];
    if (iVar19 < *(int *)((long)plVar36 + 0x9c)) {
      *(int *)(plVar36 + 0x13) = iVar19 + 1;
      lVar23 = (long)iVar19;
      lVar21 = plVar36[0x12];
      *(undefined8 *)(lVar21 + lVar23 * 0x18) = 0x3a;
      *(undefined8 *)(lVar21 + 8 + lVar23 * 0x18) = 0;
      *(undefined8 *)(lVar21 + 0x10 + lVar23 * 0x18) = 0;
    }
    else {
      iVar19 = growOp3(plVar36,0x3a,0,0,0);
    }
  }
  if (cVar10 == -0x80) {
    sqlite3VdbeAddOp3(plVar36,0x46,0,param_3,0);
  }
  else {
    sqlite3VdbeAddOp3(plVar36,0x5a,uVar16,param_3,uVar17);
  }
  if (iVar42 == iVar18 + -1) goto LAB_00475a30;
  if (bVar45 == 0x35) {
    sqlite3VdbeAddOp3(plVar36,0x33,param_3,iVar43,0);
  }
  else {
    sqlite3VdbeAddOp3(plVar36,0xb,0,iVar43,0);
    if (iVar42 == iVar18 + -2) {
      bVar45 = bVar41;
    }
  }
  iVar42 = iVar42 + 1;
  goto LAB_00475834;
LAB_00475a30:
  iVar18 = (int)plVar36[0x13];
  iVar43 = iVar18 + -1;
  if (-1 < iVar19) {
    iVar43 = iVar19;
  }
  puVar32 = &dummy_68;
  if (*(char *)(*plVar36 + 99) == '\0') {
    puVar32 = (undefined1 *)(plVar36[0x12] + (long)iVar43 * 0x18);
  }
  lVar21 = plVar36[3];
  *(int *)(puVar32 + 8) = iVar18;
  if (*(int *)(lVar21 + 0x44) + *(int *)(lVar21 + 0x48) < 0) {
    resizeResolveLabel(lVar21,plVar36);
  }
  else {
    *(int *)(*(long *)(lVar21 + 0x50) + (long)-iVar38 * 4) = iVar18;
  }
  if (bVar41 == 0x34) {
    sqlite3VdbeAddOp3(plVar36,0x13,param_3,param_3,0);
  }
  goto LAB_004745b0;
switchD_0047452f_caseD_15:
  sqlite3VdbeAddOp3(plVar36,0x49,0,param_3,0);
  goto LAB_004745b0;
  while (iVar18 = iVar18 + puVar39[(long)iVar18 + 1], iVar18 < (int)puVar39[1]) {
LAB_00474bec:
    if ((int)*(short *)(local_168 + 0x30) == puVar39[iVar18]) {
      puVar34 = puVar39 + (long)iVar18 + 2;
      goto LAB_00474bf9;
    }
  }
LAB_00475bfd:
  puVar34 = (undefined4 *)0x0;
LAB_00474bf9:
  lVar21 = *plVar36;
  *puVar39 = 0;
  if (*(char *)(lVar21 + 99) == '\0') {
    lVar21 = (long)(int)plVar36[0x13] * 3 + -3;
    lVar23 = plVar36[0x12];
    *(undefined1 *)(lVar23 + 1 + lVar21 * 8) = 0xff;
    *(undefined4 **)(lVar23 + 0x10 + lVar21 * 8) = puVar34;
  }
LAB_004745b0:
  uVar27 = (ulong)param_3;
LAB_004745b3:
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar27;
  }
LAB_004762e3:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

