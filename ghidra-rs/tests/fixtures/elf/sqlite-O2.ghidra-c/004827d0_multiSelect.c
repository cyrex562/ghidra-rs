
uint multiSelect(long *param_1,byte *param_2,char *param_3)

{
  uint *puVar1;
  ushort *puVar2;
  long lVar3;
  undefined8 uVar4;
  undefined4 uVar5;
  byte bVar6;
  undefined1 uVar7;
  undefined2 uVar8;
  short sVar9;
  short sVar10;
  int iVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  uint uVar18;
  int iVar19;
  int iVar20;
  byte *pbVar21;
  long lVar22;
  int *piVar23;
  int *piVar24;
  undefined8 uVar25;
  undefined8 uVar26;
  long *plVar27;
  long lVar28;
  long lVar29;
  undefined1 *puVar30;
  int *piVar31;
  long lVar32;
  char *pcVar33;
  char cVar34;
  int iVar35;
  undefined8 extraout_RDX;
  int iVar36;
  uint uVar37;
  int iVar38;
  uint uVar39;
  int iVar40;
  long *plVar41;
  ulong uVar42;
  byte *pbVar43;
  long in_FS_OFFSET;
  bool bVar44;
  undefined8 local_148;
  int *local_138;
  undefined8 *local_130;
  int *local_100;
  int local_f4;
  int local_f0;
  undefined8 local_e8;
  undefined4 local_cc;
  undefined8 local_c8;
  undefined4 uStack_c0;
  undefined4 uStack_bc;
  undefined4 uStack_b8;
  undefined4 uStack_b4;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined1 local_98 [4];
  int local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined8 local_80;
  undefined8 local_68;
  undefined8 local_60;
  undefined4 local_58;
  undefined8 local_50;
  int *local_48;
  long local_40;
  
  local_c8 = *(undefined8 *)param_3;
  cVar34 = *param_3;
  iVar15 = *(int *)(param_3 + 4);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar3 = *param_1;
  uStack_c0 = (undefined4)*(undefined8 *)(param_3 + 8);
  uStack_bc = (undefined4)((ulong)*(undefined8 *)(param_3 + 8) >> 0x20);
  uStack_b0 = *(undefined8 *)(param_3 + 0x18);
  uStack_b8 = (undefined4)*(undefined8 *)(param_3 + 0x10);
  uStack_b4 = (undefined4)((ulong)*(undefined8 *)(param_3 + 0x10) >> 0x20);
  lVar29 = *(long *)(param_2 + 0x50);
  local_a8 = *(undefined8 *)(param_3 + 0x20);
  uVar25 = *(undefined8 *)(param_3 + 0xc);
  plVar27 = (long *)param_1[2];
  if (plVar27 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar3 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar27 = (long *)sqlite3VdbeCreate(param_1);
    if (cVar34 != '\f') goto LAB_0048285c;
LAB_004835d4:
    cVar34 = '\x0e';
    sqlite3VdbeAddOp3(plVar27,0x73,iVar15,**(undefined4 **)(param_2 + 0x20),0);
    uVar18 = *(uint *)(param_2 + 4);
    uVar13 = uStack_bc;
  }
  else {
    if (cVar34 == '\f') goto LAB_004835d4;
LAB_0048285c:
    uVar18 = *(uint *)(param_2 + 4);
    uVar13 = uStack_bc;
  }
  if (((uVar18 & 0x400) != 0) && (*(long *)(param_2 + 0x70) == 0)) {
    lVar22 = *(long *)(param_2 + 0x60);
    iVar36 = 1;
    pbVar21 = param_2;
    do {
      pbVar43 = *(byte **)(pbVar21 + 0x50);
      if (pbVar43 == (byte *)0x0) {
        pcVar33 = "";
        if (iVar36 != 1) {
          pcVar33 = "S";
        }
        uStack_bc = uVar13;
        sqlite3VdbeExplain(param_1,0,"SCAN %d CONSTANT ROW%s",iVar36,pcVar33);
        goto LAB_004836b0;
      }
      iVar36 = iVar36 + (uint)(lVar22 == 0);
      pbVar21 = pbVar43;
    } while (*(long *)(pbVar43 + 0x70) == 0);
  }
  uStack_bc = (undefined4)uVar25;
  uVar5 = uStack_bc;
  local_148._4_4_ = (undefined4)((ulong)uVar25 >> 0x20);
  if ((uVar18 & 0x2000) == 0) {
LAB_00482910:
    local_138 = *(int **)(param_2 + 0x48);
    if (local_138 == (int *)0x0) {
      uStack_bc = uVar13;
      if (*(long *)(lVar29 + 0x50) == 0) {
        sqlite3VdbeExplain(param_1,1,"COMPOUND QUERY");
        sqlite3VdbeExplain(param_1,1,"LEFT-MOST SUBQUERY");
      }
      if (*param_2 == 0x86) {
        local_c8 = CONCAT44(iVar15,(undefined4)local_c8);
        local_c8 = CONCAT71(local_c8._1_7_,cVar34);
        *(undefined8 *)(lVar29 + 8) = *(undefined8 *)(param_2 + 8);
        local_68 = local_68 & 0xffffffff00000000;
        *(undefined8 *)(lVar29 + 0x60) = *(undefined8 *)(param_2 + 0x60);
        uStack_bc = uVar5;
        uStack_b8 = local_148._4_4_;
        uVar18 = sqlite3Select(param_1,lVar29,&local_c8);
        *(undefined8 *)(lVar29 + 0x60) = 0;
        if (uVar18 != 0) {
          *(ulong *)(param_3 + 0xc) = CONCAT44(uStack_b8,uStack_bc);
          goto LAB_004828e0;
        }
        param_2[0x50] = 0;
        param_2[0x51] = 0;
        param_2[0x52] = 0;
        param_2[0x53] = 0;
        param_2[0x54] = 0;
        param_2[0x55] = 0;
        param_2[0x56] = 0;
        param_2[0x57] = 0;
        uVar42 = *(ulong *)(lVar29 + 8);
        *(ulong *)(param_2 + 8) = uVar42;
        iVar15 = 0;
        if ((int)uVar42 != 0) {
          iVar15 = (int)plVar27[0x13];
          if (iVar15 < *(int *)((long)plVar27 + 0x9c)) {
            iVar36 = (int)(uVar42 >> 0x20);
            *(int *)(plVar27 + 0x13) = iVar15 + 1;
            lVar32 = (long)iVar15;
            lVar22 = plVar27[0x12];
            *(undefined8 *)(lVar22 + 8 + lVar32 * 0x18) = 0;
            *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
            *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0x14;
            *(int *)(lVar22 + 4 + lVar32 * 0x18) = (int)uVar42;
          }
          else {
            iVar15 = growOp3(plVar27,0x14,uVar42 & 0xffffffff,0,0);
            iVar36 = *(int *)(param_2 + 0xc);
          }
          if (iVar36 != 0) {
            sqlite3VdbeAddOp3(plVar27,0x9e,*(undefined4 *)(param_2 + 8),iVar36 + 1);
          }
        }
        sqlite3VdbeExplain(param_1,1,"UNION ALL");
        uVar18 = sqlite3Select(param_1,param_2,&local_c8);
        uVar25 = CONCAT44(uStack_b8,uStack_bc);
        local_130 = *(undefined8 **)(param_2 + 0x50);
        *(long *)(param_2 + 0x50) = lVar29;
        sVar9 = sqlite3LogEstAdd((int)*(short *)(param_2 + 2),(int)*(short *)(lVar29 + 2));
        *(short *)(param_2 + 2) = sVar9;
        if ((((*(long *)(param_2 + 0x60) != 0) &&
             (iVar36 = sqlite3ExprIsInteger
                                 (*(undefined8 *)(*(long *)(param_2 + 0x60) + 0x10),&local_68),
             iVar36 != 0)) && (0 < (int)local_68)) &&
           (sVar10 = sqlite3LogEst((long)(int)local_68), sVar10 < sVar9)) {
          *(short *)(param_2 + 2) = sVar10;
        }
        if (iVar15 != 0) {
          if (iVar15 < 0) {
            iVar15 = (int)plVar27[0x13] + -1;
          }
          puVar30 = &dummy_68;
          if (*(char *)(*plVar27 + 99) == '\0') {
            puVar30 = (undefined1 *)(plVar27[0x12] + (long)iVar15 * 0x18);
          }
          *(int *)(puVar30 + 8) = (int)plVar27[0x13];
        }
      }
      else if ((*param_2 & 0xfd) == 0x85) {
        iVar36 = iVar15;
        if (cVar34 != '\x01') {
          iVar36 = *(int *)((long)param_1 + 0x34);
          *(int *)((long)param_1 + 0x34) = iVar36 + 1;
          iVar19 = (int)plVar27[0x13];
          if (iVar19 < *(int *)((long)plVar27 + 0x9c)) {
            *(int *)(plVar27 + 0x13) = iVar19 + 1;
            lVar32 = (long)iVar19;
            lVar22 = plVar27[0x12];
            *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar36;
            *(undefined8 *)(lVar22 + 8 + lVar32 * 0x18) = 0;
            *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
            *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0x73;
          }
          else {
            iVar19 = growOp3(plVar27,0x73,iVar36,0,0);
          }
          *(int *)(param_2 + 0x14) = iVar19;
          pbVar21 = param_2;
          do {
            pbVar43 = pbVar21;
            pbVar21 = *(byte **)(pbVar43 + 0x58);
          } while (pbVar21 != (byte *)0x0);
          puVar1 = (uint *)(pbVar43 + 4);
          *puVar1 = *puVar1 | 0x20;
        }
        local_68 = CONCAT71(local_68._1_7_,1);
        local_50 = 0;
        local_68 = CONCAT44(iVar36,(int)local_68);
        local_60 = 0;
        local_58 = 0;
        uVar18 = sqlite3Select(param_1,lVar29,&local_68);
        if (uVar18 != 0) goto LAB_00483e82;
        bVar6 = *param_2;
        uVar4 = *(undefined8 *)(param_2 + 0x60);
        if (bVar6 == 0x87) {
          uVar7 = 2;
          pcVar33 = "EXCEPT";
        }
        else if (bVar6 == 0x86) {
          uVar7 = 1;
          pcVar33 = "UNION ALL";
        }
        else {
          pcVar33 = "UNION";
          uVar7 = 1;
          if (bVar6 == 0x88) {
            pcVar33 = "INTERSECT";
          }
        }
        param_2[0x50] = 0;
        param_2[0x51] = 0;
        param_2[0x52] = 0;
        param_2[0x53] = 0;
        param_2[0x54] = 0;
        param_2[0x55] = 0;
        param_2[0x56] = 0;
        param_2[0x57] = 0;
        param_2[0x60] = 0;
        param_2[0x61] = 0;
        param_2[0x62] = 0;
        param_2[99] = 0;
        param_2[100] = 0;
        param_2[0x65] = 0;
        param_2[0x66] = 0;
        param_2[0x67] = 0;
        local_68 = CONCAT71(local_68._1_7_,uVar7);
        sqlite3VdbeExplain(param_1,1,"%s USING TEMP B-TREE",pcVar33);
        uVar18 = sqlite3Select(param_1,param_2,&local_68);
        param_2[0x48] = 0;
        param_2[0x49] = 0;
        param_2[0x4a] = 0;
        param_2[0x4b] = 0;
        param_2[0x4c] = 0;
        param_2[0x4d] = 0;
        param_2[0x4e] = 0;
        param_2[0x4f] = 0;
        local_130 = *(undefined8 **)(param_2 + 0x50);
        *(long *)(param_2 + 0x50) = lVar29;
        if (*param_2 == 0x85) {
          uVar8 = sqlite3LogEstAdd((int)*(short *)(param_2 + 2),(int)*(short *)(lVar29 + 2));
          *(undefined2 *)(param_2 + 2) = uVar8;
        }
        if (*(long *)(param_2 + 0x60) != 0) {
          sqlite3ExprDeleteNN(lVar3);
        }
        *(undefined8 *)(param_2 + 0x60) = uVar4;
        param_2[8] = 0;
        param_2[9] = 0;
        param_2[10] = 0;
        param_2[0xb] = 0;
        param_2[0xc] = 0;
        param_2[0xd] = 0;
        param_2[0xe] = 0;
        param_2[0xf] = 0;
        if ((cVar34 != '\x01') && (*(char *)(lVar3 + 99) == '\0')) {
          iVar19 = *(int *)((long)param_1 + 0x44);
          uVar37 = iVar19 - 2;
          *(uint *)((long)param_1 + 0x44) = uVar37;
          computeLimitRegisters(param_1,param_2,iVar19 + -1);
          sqlite3VdbeAddOp3(plVar27,0x26,iVar36,iVar19 + -1,0);
          lVar22 = plVar27[0x13];
          local_c8 = CONCAT44(iVar15,(undefined4)local_c8);
          local_c8 = CONCAT71(local_c8._1_7_,cVar34);
          uStack_bc = uVar5;
          uStack_b8 = local_148._4_4_;
          selectInnerLoop(param_1,param_2,iVar36,0,0,&local_c8,uVar37);
          local_148 = CONCAT44(uStack_b8,uStack_bc);
          lVar29 = plVar27[3];
          if (*(int *)(lVar29 + 0x44) + *(int *)(lVar29 + 0x48) < 0) {
            resizeResolveLabel(lVar29,plVar27);
          }
          else {
            *(int *)(*(long *)(lVar29 + 0x50) + (long)(int)~uVar37 * 4) = (int)plVar27[0x13];
          }
          sqlite3VdbeAddOp3(plVar27,5,iVar36,(int)lVar22,0);
          lVar29 = plVar27[3];
          if (*(int *)(lVar29 + 0x44) + *(int *)(lVar29 + 0x48) < 0) {
            resizeResolveLabel(lVar29,plVar27);
          }
          else {
            *(int *)(*(long *)(lVar29 + 0x50) + (long)-iVar19 * 4) = (int)plVar27[0x13];
          }
          goto LAB_00482cfd;
        }
      }
      else {
        iVar36 = *(int *)((long)param_1 + 0x34);
        *(int *)((long)param_1 + 0x34) = iVar36 + 2;
        iVar19 = (int)plVar27[0x13];
        if (iVar19 < *(int *)((long)plVar27 + 0x9c)) {
          *(int *)(plVar27 + 0x13) = iVar19 + 1;
          lVar32 = (long)iVar19;
          lVar22 = plVar27[0x12];
          *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar36;
          *(undefined8 *)(lVar22 + 8 + lVar32 * 0x18) = 0;
          *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
          *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0x73;
        }
        else {
          iVar19 = growOp3(plVar27,0x73,iVar36,0,0);
        }
        *(int *)(param_2 + 0x14) = iVar19;
        pbVar21 = param_2;
        do {
          pbVar43 = pbVar21;
          pbVar21 = *(byte **)(pbVar43 + 0x58);
        } while (pbVar21 != (byte *)0x0);
        puVar1 = (uint *)(pbVar43 + 4);
        *puVar1 = *puVar1 | 0x20;
        local_68 = CONCAT71(local_68._1_7_,1);
        local_68 = CONCAT44(iVar36,(int)local_68);
        local_50 = 0;
        local_60 = 0;
        local_58 = 0;
        uVar18 = sqlite3Select(param_1,lVar29,&local_68);
        if (uVar18 != 0) {
LAB_00483e82:
          *(undefined8 *)(param_3 + 0xc) = uVar25;
          goto LAB_004828e0;
        }
        iVar11 = iVar36 + 1;
        iVar19 = (int)plVar27[0x13];
        if (iVar19 < *(int *)((long)plVar27 + 0x9c)) {
          *(int *)(plVar27 + 0x13) = iVar19 + 1;
          lVar32 = (long)iVar19;
          lVar22 = plVar27[0x12];
          *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar11;
          *(undefined8 *)(lVar22 + 8 + lVar32 * 0x18) = 0;
          *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
          *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0x73;
        }
        else {
          iVar19 = growOp3(plVar27,0x73,iVar11,0,0);
        }
        *(int *)(param_2 + 0x18) = iVar19;
        uVar4 = *(undefined8 *)(param_2 + 0x60);
        param_2[0x50] = 0;
        param_2[0x51] = 0;
        param_2[0x52] = 0;
        param_2[0x53] = 0;
        param_2[0x54] = 0;
        param_2[0x55] = 0;
        param_2[0x56] = 0;
        param_2[0x57] = 0;
        local_68 = CONCAT44(iVar11,(int)local_68);
        bVar6 = *param_2;
        param_2[0x60] = 0;
        param_2[0x61] = 0;
        param_2[0x62] = 0;
        param_2[99] = 0;
        param_2[100] = 0;
        param_2[0x65] = 0;
        param_2[0x66] = 0;
        param_2[0x67] = 0;
        if (bVar6 == 0x87) {
          pcVar33 = "EXCEPT";
        }
        else {
          pcVar33 = "INTERSECT";
          if ((bVar6 != 0x88) && (pcVar33 = "UNION ALL", bVar6 != 0x86)) {
            pcVar33 = "UNION";
          }
        }
        sqlite3VdbeExplain(param_1,1,"%s USING TEMP B-TREE",pcVar33);
        uVar18 = sqlite3Select(param_1,param_2,&local_68);
        local_130 = *(undefined8 **)(param_2 + 0x50);
        *(long *)(param_2 + 0x50) = lVar29;
        if (*(short *)(lVar29 + 2) < *(short *)(param_2 + 2)) {
          *(short *)(param_2 + 2) = *(short *)(lVar29 + 2);
        }
        if (*(long *)(param_2 + 0x60) != 0) {
          sqlite3ExprDeleteNN(lVar3);
        }
        *(undefined8 *)(param_2 + 0x60) = uVar4;
        if (uVar18 == 0) {
          iVar35 = *(int *)((long)param_1 + 0x44);
          iVar19 = iVar35 + -1;
          uVar37 = iVar35 - 2;
          *(uint *)((long)param_1 + 0x44) = uVar37;
          computeLimitRegisters(param_1,param_2,iVar19);
          sqlite3VdbeAddOp3(plVar27,0x26,iVar36,iVar19,0);
          if (*(char *)((long)param_1 + 0x1f) == '\0') {
            iVar38 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar38;
          }
          else {
            bVar6 = *(char *)((long)param_1 + 0x1f) - 1;
            *(byte *)((long)param_1 + 0x1f) = bVar6;
            iVar38 = *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200);
          }
          iVar20 = (int)plVar27[0x13];
          if (iVar20 < *(int *)((long)plVar27 + 0x9c)) {
            *(int *)(plVar27 + 0x13) = iVar20 + 1;
            lVar22 = (long)iVar20;
            lVar29 = plVar27[0x12];
            *(undefined4 *)(lVar29 + 0xc + lVar22 * 0x18) = 0;
            *(undefined8 *)(lVar29 + 0x10 + lVar22 * 0x18) = 0;
            *(undefined4 *)(lVar29 + lVar22 * 0x18) = 0x84;
            *(ulong *)(lVar29 + 4 + lVar22 * 0x18) = CONCAT44(iVar38,iVar36);
          }
          else {
            iVar20 = growOp3(plVar27,0x84,iVar36,iVar38,0);
          }
          sqlite3VdbeAddOp4Int(plVar27,0x1e,iVar11,uVar37,iVar38,0);
          if (iVar38 != 0) {
            bVar6 = *(byte *)((long)param_1 + 0x1f);
            if (bVar6 < 8) {
              *(byte *)((long)param_1 + 0x1f) = bVar6 + 1;
              *(int *)((long)param_1 + (ulong)bVar6 * 4 + 200) = iVar38;
            }
          }
          local_c8 = CONCAT44(iVar15,(undefined4)local_c8);
          local_c8 = CONCAT71(local_c8._1_7_,cVar34);
          uVar42 = (ulong)uVar37;
          uStack_bc = uVar5;
          uStack_b8 = local_148._4_4_;
          selectInnerLoop(param_1,param_2,iVar36,0,0,&local_c8,uVar42,iVar19);
          local_148 = CONCAT44(uStack_b8,uStack_bc);
          lVar29 = plVar27[3];
          if (*(int *)(lVar29 + 0x44) + *(int *)(lVar29 + 0x48) < 0) {
            resizeResolveLabel(lVar29,plVar27,~uVar37,uVar42);
          }
          else {
            *(int *)(*(long *)(lVar29 + 0x50) + (long)(int)~uVar37 * 4) = (int)plVar27[0x13];
          }
          sqlite3VdbeAddOp3(plVar27,5,iVar36,iVar20,0);
          lVar29 = plVar27[3];
          if (*(int *)(lVar29 + 0x44) + *(int *)(lVar29 + 0x48) < 0) {
            resizeResolveLabel(lVar29,plVar27);
          }
          else {
            *(int *)(*(long *)(lVar29 + 0x50) + (long)-iVar35 * 4) = (int)plVar27[0x13];
          }
          sqlite3VdbeAddOp3(plVar27,0x78,iVar11,0,0);
LAB_00482cfd:
          sqlite3VdbeAddOp3(plVar27,0x78,iVar36,0,0);
          uVar25 = local_148;
        }
      }
      local_148 = uVar25;
      if (*(long *)(param_2 + 0x58) == 0) {
        iVar15 = (int)param_1[0x23];
        uVar13 = 0;
        if (iVar15 != 0) {
          plVar41 = (long *)param_1[2];
          if (iVar15 < 0) {
            iVar15 = (int)plVar41[0x13] + -1;
          }
          puVar30 = &dummy_68;
          if (*(char *)(*plVar41 + 99) == '\0') {
            puVar30 = (undefined1 *)(plVar41[0x12] + (long)iVar15 * 0x18);
          }
          uVar13 = *(undefined4 *)(puVar30 + 8);
        }
        *(undefined4 *)(param_1 + 0x23) = uVar13;
      }
      if (((int)param_1[6] == 0) && ((param_2[4] & 0x20) != 0)) {
        iVar15 = **(int **)(param_2 + 0x20);
        piVar31 = (int *)sqlite3KeyInfoAlloc(lVar3,iVar15,1);
        if (piVar31 != (int *)0x0) goto LAB_0048435e;
        uVar18 = 7;
      }
      goto LAB_00483e08;
    }
    iVar36 = *local_138;
    iVar19 = *(int *)((long)param_1 + 0x44);
    lVar3 = *param_1;
    plVar27 = (long *)param_1[2];
    iVar15 = iVar19 + -1;
    uVar37 = iVar19 - 2;
    *(uint *)((long)param_1 + 0x44) = uVar37;
    lVar29 = *(long *)(param_2 + 0x50);
    uVar18 = (uint)*param_2;
    if (uVar18 == 0x86) {
      uStack_bc = uVar13;
      local_100 = (int *)sqlite3DbMallocRawNN(lVar3,(long)(iVar36 + 1) << 2);
      if (local_100 != (int *)0x0) goto LAB_00482e15;
      *(int **)(param_2 + 0x48) = local_138;
      piVar31 = (int *)0x0;
      uVar25 = sqlite3ExprListDup(*param_1,local_138,0);
      local_e8 = 0;
      local_f4 = 0;
      *(undefined8 *)(lVar29 + 0x48) = uVar25;
LAB_00482ea9:
      param_2[0x50] = 0;
      param_2[0x51] = 0;
      param_2[0x52] = 0;
      param_2[0x53] = 0;
      param_2[0x54] = 0;
      param_2[0x55] = 0;
      param_2[0x56] = 0;
      param_2[0x57] = 0;
      uVar25 = *(undefined8 *)(param_2 + 0x48);
      *(undefined8 *)(lVar29 + 0x58) = 0;
      sqlite3ResolveOrderGroupBy(param_1,param_2,uVar25,"ORDER");
      if (*(long *)(lVar29 + 0x50) == 0) {
LAB_00484734:
        sqlite3ResolveOrderGroupBy(param_1,lVar29,*(undefined8 *)(lVar29 + 0x48),"ORDER");
      }
      iVar11 = 0;
      computeLimitRegisters(param_1,param_2,iVar15);
      iVar35 = *(int *)(param_2 + 8);
      bVar44 = uVar18 == 0x86;
      local_f0 = 0;
      if (iVar35 != 0 && bVar44) {
        iVar11 = (int)param_1[7] + 1;
        local_f0 = (int)param_1[7] + 2;
        *(int *)(param_1 + 7) = local_f0;
        if (*(int *)(param_2 + 0xc) != 0) {
          iVar35 = *(int *)(param_2 + 0xc) + 1;
        }
        sqlite3VdbeAddOp3(plVar27,0x4e,iVar35,iVar11,0);
        sqlite3VdbeAddOp3(plVar27,0x4e,iVar11,local_f0,0);
        bVar44 = true;
      }
    }
    else {
      uVar39 = 1;
      uStack_bc = uVar13;
      if (*(char *)(lVar3 + 99) == '\0') {
        do {
          if (**(int **)(param_2 + 0x20) < (int)uVar39) break;
          if (iVar36 < 1) {
            iVar11 = 0;
LAB_00482dd8:
            if (iVar11 == iVar36) goto LAB_00483960;
          }
          else {
            piVar31 = local_138 + 2;
            iVar11 = 0;
            do {
              if (*(ushort *)(piVar31 + 5) == uVar39) goto LAB_00482dd8;
              iVar11 = iVar11 + 1;
              piVar31 = piVar31 + 6;
            } while (iVar11 != iVar36);
LAB_00483960:
            local_68 = 0;
            local_60 = local_60 & 0xffffffff00000000;
            lVar22 = sqlite3ExprAlloc(lVar3,0x9a,&local_68,0);
            if (lVar22 == 0) goto LAB_004845aa;
            *(uint *)(lVar22 + 8) = uVar39;
            *(uint *)(lVar22 + 4) = *(uint *)(lVar22 + 4) | 0x400;
            local_138 = (int *)sqlite3ExprListAppend(param_1,local_138,lVar22);
            *(int **)(param_2 + 0x48) = local_138;
            if (local_138 != (int *)0x0) {
              lVar22 = (long)iVar36;
              iVar36 = iVar36 + 1;
              *(short *)(local_138 + lVar22 * 6 + 7) = (short)uVar39;
            }
          }
          uVar39 = uVar39 + 1;
        } while (*(char *)(lVar3 + 99) == '\0');
      }
      else {
      }
      local_100 = (int *)sqlite3DbMallocRawNN(lVar3,(long)(iVar36 + 1) << 2);
      if (local_100 == (int *)0x0) {
        *(int **)(param_2 + 0x48) = local_138;
        uVar25 = sqlite3ExprListDup(*param_1,local_138,0);
        local_e8 = 0;
        *(undefined8 *)(lVar29 + 0x48) = uVar25;
      }
      else {
LAB_00482e15:
        *local_100 = iVar36;
        if (0 < iVar36) {
          piVar31 = local_138 + 2;
          piVar23 = local_100 + 1;
          do {
            puVar2 = (ushort *)(piVar31 + 5);
            piVar24 = piVar23 + 1;
            piVar31 = piVar31 + 6;
            *piVar23 = *puVar2 - 1;
            piVar23 = piVar24;
          } while (local_100 + (ulong)(iVar36 - 1) + 2 != piVar24);
        }
        piVar31 = (int *)0x0;
        local_e8 = multiSelectOrderByKeyInfo_constprop_0(param_1,param_2);
        lVar22 = *param_1;
        *(int **)(param_2 + 0x48) = local_138;
        uVar25 = sqlite3ExprListDup(lVar22,local_138,0);
        local_f4 = 0;
        *(undefined8 *)(lVar29 + 0x48) = uVar25;
        if (uVar18 == 0x86) goto LAB_00482ea9;
      }
      iVar11 = **(int **)(param_2 + 0x20);
      local_f4 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar11 + 1 + (int)param_1[7];
      sqlite3VdbeAddOp3(plVar27,0x46,0,local_f4,0);
      piVar31 = (int *)sqlite3KeyInfoAlloc(lVar3,iVar11,1);
      if ((piVar31 != (int *)0x0) && (0 < iVar11)) {
        uVar42 = 0;
        do {
          lVar22 = *(long *)(param_2 + 0x50);
          iVar35 = (int)uVar42;
          if ((lVar22 == 0) ||
             (((lVar32 = *(long *)(lVar22 + 0x50), lVar32 == 0 ||
               (((*(long *)(lVar32 + 0x50) == 0 ||
                 (lVar28 = multiSelectCollSeq(param_1,*(long *)(lVar32 + 0x50),uVar42 & 0xffffffff),
                 lVar28 == 0)) &&
                ((**(int **)(lVar32 + 0x20) <= iVar35 ||
                 (lVar28 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                       (*(int **)(lVar32 + 0x20) +
                                                       (long)iVar35 * 6 + 2)), lVar28 == 0)))))) &&
              ((**(int **)(lVar22 + 0x20) <= iVar35 ||
               (lVar28 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                     (*(int **)(lVar22 + 0x20) +
                                                     (long)iVar35 * 6 + 2)), lVar28 == 0)))))) {
            if (iVar35 < **(int **)(param_2 + 0x20)) {
              lVar28 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                   (*(int **)(param_2 + 0x20) + (long)iVar35 * 6 + 2
                                                   ));
            }
            else {
              lVar28 = 0;
            }
          }
          *(long *)(piVar31 + uVar42 * 2 + 8) = lVar28;
          *(undefined1 *)(*(long *)(piVar31 + 6) + uVar42) = 0;
          uVar42 = uVar42 + 1;
        } while ((long)iVar11 != uVar42);
        goto LAB_00482ea9;
      }
      param_2[0x50] = 0;
      param_2[0x51] = 0;
      param_2[0x52] = 0;
      param_2[0x53] = 0;
      param_2[0x54] = 0;
      param_2[0x55] = 0;
      param_2[0x56] = 0;
      param_2[0x57] = 0;
      uVar25 = *(undefined8 *)(param_2 + 0x48);
      *(undefined8 *)(lVar29 + 0x58) = 0;
      sqlite3ResolveOrderGroupBy(param_1,param_2,uVar25,"ORDER");
      if (*(long *)(lVar29 + 0x50) == 0) goto LAB_00484734;
      iVar11 = 0;
      computeLimitRegisters(param_1,param_2,iVar15);
      bVar44 = false;
      local_f0 = 0;
    }
    local_130 = &local_68;
    if (*(long *)(param_2 + 0x60) != 0) {
      sqlite3ExprDeleteNN(lVar3);
    }
    param_2[0x60] = 0;
    param_2[0x61] = 0;
    param_2[0x62] = 0;
    param_2[99] = 0;
    param_2[100] = 0;
    param_2[0x65] = 0;
    param_2[0x66] = 0;
    param_2[0x67] = 0;
    local_98[0] = 0xd;
    iVar14 = (int)param_1[7];
    local_90 = 0;
    local_80 = 0;
    iVar35 = iVar14 + 1;
    iVar38 = iVar14 + 2;
    local_88 = 0;
    iVar20 = iVar14 + 3;
    iVar14 = iVar14 + 4;
    *(int *)(param_1 + 7) = iVar14;
    bVar6 = *param_2;
    local_68 = CONCAT71(local_68._1_7_,0xd);
    local_68 = CONCAT44(iVar38,(int)local_68);
    local_60 = local_60 & 0xffffffff00000000;
    local_50 = 0;
    local_58 = 0;
    if (bVar6 == 0x87) {
      pcVar33 = "EXCEPT";
    }
    else {
      pcVar33 = "INTERSECT";
      if ((bVar6 != 0x88) && (pcVar33 = "UNION ALL", bVar6 != 0x86)) {
        pcVar33 = "UNION";
      }
    }
    local_94 = iVar35;
    sqlite3VdbeExplain(param_1,1,"MERGE (%s)",pcVar33);
    iVar17 = (int)plVar27[0x13];
    if (iVar17 < *(int *)((long)plVar27 + 0x9c)) {
      lVar32 = (long)iVar17;
      *(int *)(plVar27 + 0x13) = iVar17 + 1;
      lVar22 = plVar27[0x12];
      *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar35;
      *(undefined4 *)(lVar22 + 8 + lVar32 * 0x18) = 0;
      *(int *)(lVar22 + 0xc + lVar32 * 0x18) = iVar17 + 1;
      *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
      *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0xd;
    }
    else {
      iVar17 = growOp3(plVar27,0xd,iVar35,0);
    }
    *(int *)(lVar29 + 8) = iVar11;
    sqlite3VdbeExplain(param_1,1,&DAT_004b7eb4);
    local_8c = 0;
    sqlite3Select(param_1,lVar29,local_98);
    uVar13 = local_8c;
    sqlite3VdbeAddOp3(plVar27,0x43,iVar35,0,0);
    lVar22 = plVar27[3];
    *(undefined1 *)(lVar22 + 0x1f) = 0;
    lVar32 = *plVar27;
    *(undefined4 *)(lVar22 + 0x28) = 0;
    iVar11 = (int)plVar27[0x13];
    if (iVar17 < 0) {
      iVar17 = iVar11 + -1;
    }
    puVar30 = &dummy_68;
    if (*(char *)(lVar32 + 99) == '\0') {
      puVar30 = (undefined1 *)(plVar27[0x12] + (long)iVar17 * 0x18);
    }
    *(int *)(puVar30 + 8) = iVar11;
    if (iVar11 < *(int *)((long)plVar27 + 0x9c)) {
      lVar32 = (long)iVar11;
      *(int *)(plVar27 + 0x13) = iVar11 + 1;
      lVar22 = plVar27[0x12];
      *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar38;
      *(undefined4 *)(lVar22 + 8 + lVar32 * 0x18) = 0;
      *(int *)(lVar22 + 0xc + lVar32 * 0x18) = iVar11 + 1;
      *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
      *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0xd;
    }
    else {
      iVar11 = growOp3(plVar27,0xd,iVar38,0);
    }
    uVar25 = *(undefined8 *)(param_2 + 8);
    param_2[0xc] = 0;
    param_2[0xd] = 0;
    param_2[0xe] = 0;
    param_2[0xf] = 0;
    *(int *)(param_2 + 8) = local_f0;
    sqlite3VdbeExplain(param_1,1,"RIGHT");
    local_60 = local_60 & 0xffffffff;
    sqlite3Select(param_1,param_2,local_130);
    uVar5 = local_60._4_4_;
    *(undefined8 *)(param_2 + 8) = uVar25;
    sqlite3VdbeAddOp3(plVar27,0x43,iVar38,0,0);
    lVar22 = plVar27[3];
    *(undefined1 *)(lVar22 + 0x1f) = 0;
    *(undefined4 *)(lVar22 + 0x28) = 0;
    uVar12 = generateOutputSubroutine
                       (param_1,param_2,local_98,param_3,iVar20,local_f4,piVar31,iVar15);
    if (uVar18 - 0x85 < 2) {
      piVar23 = piVar31;
      local_cc = generateOutputSubroutine
                           (param_1,param_2,local_130,param_3,iVar14,local_f4,piVar31,iVar15);
      if ((piVar31 != (int *)0x0) && (*piVar31 = *piVar31 + -1, *piVar31 == 0)) {
        sqlite3DbFreeNN(*(undefined8 *)(piVar31 + 4),piVar31,extraout_RDX,piVar23);
      }
LAB_00484255:
      iVar17 = (int)plVar27[0x13];
      iVar16 = *(int *)((long)plVar27 + 0x9c);
      if (iVar17 < iVar16) {
        local_f4 = iVar17 + 1;
        *(int *)(plVar27 + 0x13) = local_f4;
        lVar32 = (long)iVar17;
        lVar22 = plVar27[0x12];
        *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar14;
        *(undefined4 *)(lVar22 + 0xc + lVar32 * 0x18) = 0;
        *(undefined4 *)(lVar22 + 8 + lVar32 * 0x18) = local_cc;
        *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
        *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0xc;
      }
      else {
        iVar17 = growOp3(plVar27,0xc,iVar14,local_cc,0);
        iVar16 = *(int *)((long)plVar27 + 0x9c);
        local_f4 = (int)plVar27[0x13];
      }
      if (local_f4 < iVar16) {
        *(int *)(plVar27 + 0x13) = local_f4 + 1;
        lVar32 = (long)local_f4;
        lVar22 = plVar27[0x12];
        *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar38;
        *(int *)(lVar22 + 8 + lVar32 * 0x18) = iVar15;
        *(undefined4 *)(lVar22 + 0xc + lVar32 * 0x18) = 0;
        *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
        *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0xe;
      }
      else {
        local_f4 = growOp3(plVar27,0xe,iVar38,iVar15,0);
      }
      sqlite3VdbeGoto_isra_0(plVar27,iVar17);
      uVar8 = sqlite3LogEstAdd((int)*(short *)(param_2 + 2),(int)*(short *)(lVar29 + 2));
      *(undefined2 *)(param_2 + 2) = uVar8;
    }
    else {
      if ((piVar31 != (int *)0x0) && (*piVar31 = *piVar31 + -1, *piVar31 == 0)) {
        sqlite3DbFreeNN(*(undefined8 *)(piVar31 + 4),piVar31);
      }
      if (1 < uVar18 - 0x87) {
        local_cc = 0;
        goto LAB_00484255;
      }
      local_cc = 0;
      iVar17 = iVar15;
      local_f4 = iVar15;
    }
    if (uVar18 == 0x88) {
      iVar16 = iVar17;
      if (*(short *)(lVar29 + 2) < *(short *)(param_2 + 2)) {
        *(short *)(param_2 + 2) = *(short *)(lVar29 + 2);
      }
    }
    else {
      iVar16 = (int)plVar27[0x13];
      if (iVar16 < *(int *)((long)plVar27 + 0x9c)) {
        *(int *)(plVar27 + 0x13) = iVar16 + 1;
        lVar32 = (long)iVar16;
        lVar22 = plVar27[0x12];
        *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar20;
        *(undefined4 *)(lVar22 + 0xc + lVar32 * 0x18) = 0;
        *(undefined4 *)(lVar22 + 8 + lVar32 * 0x18) = uVar12;
        *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
        *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0xc;
      }
      else {
        iVar16 = growOp3(plVar27,0xc,iVar20,uVar12,0);
      }
      sqlite3VdbeAddOp3(plVar27,0xe,iVar35,iVar15,0);
      sqlite3VdbeGoto_isra_0(plVar27,iVar16);
    }
    iVar15 = (int)plVar27[0x13];
    if (iVar15 < *(int *)((long)plVar27 + 0x9c)) {
      *(int *)(plVar27 + 0x13) = iVar15 + 1;
      lVar32 = (long)iVar15;
      lVar22 = plVar27[0x12];
      *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar20;
      *(undefined4 *)(lVar22 + 8 + lVar32 * 0x18) = uVar12;
      *(undefined4 *)(lVar22 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
      *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0xc;
    }
    else {
      iVar15 = growOp3(plVar27,0xc,iVar20,uVar12,0);
    }
    sqlite3VdbeAddOp3(plVar27,0xe,iVar35,iVar17,0);
    iVar20 = (int)plVar27[0x13];
    lVar22 = (long)iVar20;
    if (iVar20 < *(int *)((long)plVar27 + 0x9c)) {
      iVar20 = iVar20 + 1;
      lVar32 = plVar27[0x12];
      *(int *)(plVar27 + 0x13) = iVar20;
      *(uint *)(lVar32 + 8 + lVar22 * 0x18) = uVar37;
      *(undefined4 *)(lVar32 + 0xc + lVar22 * 0x18) = 0;
      *(undefined8 *)(lVar32 + 0x10 + lVar22 * 0x18) = 0;
      *(undefined8 *)(lVar32 + lVar22 * 0x18) = 0xb;
    }
    else {
      growOp3(plVar27,0xb,0,uVar37,0);
      iVar20 = (int)plVar27[0x13];
    }
    iVar40 = iVar15;
    if (bVar44) {
LAB_00484092:
      if (uVar18 - 0x85 < 2) {
        sqlite3VdbeAddOp3(plVar27,0xc,iVar14,local_cc,0);
      }
    }
    else {
      if (uVar18 != 0x88) {
        if (iVar20 < *(int *)((long)plVar27 + 0x9c)) {
          *(int *)(plVar27 + 0x13) = iVar20 + 1;
          lVar32 = (long)iVar20;
          lVar22 = plVar27[0x12];
          *(int *)(lVar22 + 4 + lVar32 * 0x18) = iVar35;
          *(undefined4 *)(lVar22 + 0xc + lVar32 * 0x18) = 0;
          *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
          *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0xe;
          *(int *)(lVar22 + 8 + lVar32 * 0x18) = iVar17;
        }
        else {
          iVar20 = growOp3(plVar27,0xe,iVar35,iVar17,0);
        }
        sqlite3VdbeGoto_isra_0(plVar27,uVar37);
        iVar40 = iVar20;
        iVar20 = (int)plVar27[0x13];
        goto LAB_00484092;
      }
      iVar15 = iVar15 + 1;
    }
    sqlite3VdbeAddOp3(plVar27,0xe,iVar38,iVar16,0);
    iVar14 = (int)plVar27[0x13];
    lVar22 = (long)iVar14;
    if (iVar14 < *(int *)((long)plVar27 + 0x9c)) {
      iVar14 = iVar14 + 1;
      lVar32 = plVar27[0x12];
      *(int *)(plVar27 + 0x13) = iVar14;
      *(uint *)(lVar32 + 8 + lVar22 * 0x18) = uVar37;
      *(undefined4 *)(lVar32 + 0xc + lVar22 * 0x18) = 0;
      *(undefined8 *)(lVar32 + 0x10 + lVar22 * 0x18) = 0;
      *(undefined8 *)(lVar32 + lVar22 * 0x18) = 0xb;
    }
    else {
      growOp3(plVar27,0xb,0,uVar37,0);
      iVar14 = (int)plVar27[0x13];
    }
    iVar17 = iVar14 + -1;
    if (-1 < iVar11) {
      iVar17 = iVar11;
    }
    puVar30 = &dummy_68;
    if (*(char *)(*plVar27 + 99) == '\0') {
      puVar30 = (undefined1 *)(plVar27[0x12] + (long)iVar17 * 0x18);
    }
    *(int *)(puVar30 + 8) = iVar14;
    sqlite3VdbeAddOp3(plVar27,0xe,iVar35,local_f4,0);
    sqlite3VdbeAddOp3(plVar27,0xe,iVar38,iVar16,0);
    lVar22 = plVar27[3];
    if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
      resizeResolveLabel(lVar22,plVar27);
    }
    else {
      *(int *)(*(long *)(lVar22 + 0x50) + (long)(int)~uVar37 * 4) = (int)plVar27[0x13];
    }
    uVar12 = 0xffffffff;
    sqlite3VdbeAddOp4(plVar27,0x57,0,0,0,local_100,0xfffffffffffffff1);
    sqlite3VdbeAddOp4(plVar27,0x58,uVar13,uVar5,iVar36,local_e8,CONCAT44(uVar12,0xfffffff7));
    if (0 < (int)plVar27[0x13]) {
      *(undefined2 *)(plVar27[0x12] + ((long)(int)plVar27[0x13] * 3 + -3) * 8 + 2) = 1;
    }
    sqlite3VdbeAddOp3(plVar27,0x10,iVar15,iVar40,iVar20);
    lVar22 = plVar27[3];
    if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
      resizeResolveLabel(lVar22,plVar27);
    }
    else {
      *(int *)(*(long *)(lVar22 + 0x50) + (long)-iVar19 * 4) = (int)plVar27[0x13];
    }
    if (*(long *)(param_2 + 0x50) != 0) {
      clearSelect(lVar3,*(long *)(param_2 + 0x50),1);
    }
    lVar22 = *(long *)(lVar29 + 0x48);
    *(long *)(param_2 + 0x50) = lVar29;
    *(byte **)(lVar29 + 0x58) = param_2;
    if (lVar22 != 0) {
      exprListDeleteNN(lVar3);
    }
    *(undefined8 *)(lVar29 + 0x48) = 0;
    iVar15 = (int)param_1[0x23];
    uVar13 = 0;
    if (iVar15 != 0) {
      plVar27 = (long *)param_1[2];
      if (iVar15 < 0) {
        iVar15 = (int)plVar27[0x13] + -1;
      }
      puVar30 = &dummy_68;
      if (*(char *)(*plVar27 + 99) == '\0') {
        puVar30 = (undefined1 *)(plVar27[0x12] + (long)iVar15 * 0x18);
      }
      uVar13 = *(undefined4 *)(puVar30 + 8);
    }
    *(undefined4 *)(param_1 + 0x23) = uVar13;
    uVar18 = (uint)((int)param_1[6] != 0);
    goto LAB_004828e0;
  }
  pbVar21 = param_2;
  while ((uVar18 & 0x2000) != 0) {
    pbVar21 = *(byte **)(pbVar21 + 0x50);
    if (pbVar21 == (byte *)0x0) goto LAB_00482910;
    uVar18 = *(uint *)(pbVar21 + 4);
  }
  if (*(long *)(param_2 + 0x70) == 0) {
    piVar31 = *(int **)(param_2 + 0x28);
    uVar12 = **(undefined4 **)(param_2 + 0x20);
    lVar29 = param_1[2];
    uStack_bc = uVar13;
    iVar36 = sqlite3AuthCheck(param_1,0x21,0,0,0);
    if (iVar36 == 0) {
      iVar36 = *(int *)((long)param_1 + 0x44);
      iVar38 = iVar36 + -1;
      *(int *)((long)param_1 + 0x44) = iVar38;
      param_2[2] = 0x40;
      param_2[3] = 1;
      computeLimitRegisters(param_1,param_2,iVar38);
      uVar4 = *(undefined8 *)(param_2 + 0x60);
      iVar35 = 0;
      param_2[0x60] = 0;
      param_2[0x61] = 0;
      param_2[0x62] = 0;
      param_2[99] = 0;
      param_2[100] = 0;
      param_2[0x65] = 0;
      param_2[0x66] = 0;
      param_2[0x67] = 0;
      iVar19 = *(int *)(param_2 + 8);
      iVar11 = *(int *)(param_2 + 0xc);
      param_2[8] = 0;
      param_2[9] = 0;
      param_2[10] = 0;
      param_2[0xb] = 0;
      param_2[0xc] = 0;
      param_2[0xd] = 0;
      param_2[0xe] = 0;
      param_2[0xf] = 0;
      piVar23 = *(int **)(param_2 + 0x48);
      if (0 < *piVar31) {
        do {
          if ((*(byte *)((long)piVar31 + (long)iVar35 * 0x70 + 0x45) & 0x20) != 0) {
            iVar35 = piVar31[(long)iVar35 * 0x1c + 0x12];
            goto LAB_004837fe;
          }
          iVar35 = iVar35 + 1;
        } while (*piVar31 != iVar35);
      }
      iVar35 = 0;
LAB_004837fe:
      iVar20 = *(int *)((long)param_1 + 0x34);
      local_130._0_4_ = iVar20 + 1;
      *(int *)((long)param_1 + 0x34) = (int)local_130;
      iVar14 = (int)param_1[7] + 1;
      if (*param_2 == 0x85) {
        if (piVar23 != (int *)0x0) {
          local_68 = CONCAT71(local_68._1_7_,6);
          *(int *)((long)param_1 + 0x34) = iVar20 + 2;
          goto LAB_00483873;
        }
        local_68 = CONCAT71(local_68._1_7_,5);
        local_68 = CONCAT44(iVar20,(int)local_68);
        *(int *)((long)param_1 + 0x34) = iVar20 + 2;
        local_50 = 0;
        *(int *)(param_1 + 7) = iVar14;
        local_60 = 0;
        local_58 = 0;
        sqlite3VdbeAddOp3(lVar29,0x77,iVar35,iVar14,uVar12);
        sqlite3VdbeAddOp3(lVar29,0x73,iVar20,uVar12,0);
LAB_004838e7:
        if ((int)local_130 == 0) goto LAB_004838f0;
        iVar17 = *(int *)(lVar29 + 0x98);
        if (iVar17 < *(int *)(lVar29 + 0x9c)) {
          *(int *)(lVar29 + 0x98) = iVar17 + 1;
          lVar32 = (long)iVar17;
          lVar22 = *(long *)(lVar29 + 0x90);
          *(int *)(lVar22 + 4 + lVar32 * 0x18) = (int)local_130;
          *(undefined8 *)(lVar22 + 8 + lVar32 * 0x18) = 0;
          *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
          *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0x73;
        }
        else {
          iVar17 = growOp3(lVar29,0x73,(int)local_130,0,0);
        }
        *(int *)(param_2 + 0x14) = iVar17;
        uVar18 = *(uint *)(param_2 + 4) | 0x20;
        *(uint *)(param_2 + 4) = uVar18;
      }
      else {
        if (piVar23 != (int *)0x0) {
          local_68 = CONCAT71(local_68._1_7_,7);
          local_130._0_4_ = 0;
LAB_00483873:
          local_68 = CONCAT44(iVar20,(int)local_68);
          local_50 = 0;
          local_58 = 0;
          local_60 = 0;
          *(int *)(param_1 + 7) = iVar14;
          sqlite3VdbeAddOp3(lVar29,0x77,iVar35,iVar14,uVar12);
          uVar26 = multiSelectOrderByKeyInfo_constprop_0(param_1,param_2);
          sqlite3VdbeAddOp4(lVar29,0x73,iVar20,*piVar23 + 2,0,uVar26,0xfffffffffffffff7);
          local_48 = piVar23;
          goto LAB_004838e7;
        }
        local_68 = CONCAT71(local_68._1_7_,8);
        *(int *)(param_1 + 7) = iVar14;
        local_68 = CONCAT44(iVar20,(int)local_68);
        local_50 = 0;
        local_60 = 0;
        local_58 = 0;
        sqlite3VdbeAddOp3(lVar29,0x77,iVar35,iVar14,uVar12);
        sqlite3VdbeAddOp3(lVar29,0x73,iVar20,uVar12,0);
LAB_004838f0:
        uVar18 = *(uint *)(param_2 + 4);
      }
      param_2[0x48] = 0;
      param_2[0x49] = 0;
      param_2[0x4a] = 0;
      param_2[0x4b] = 0;
      param_2[0x4c] = 0;
      param_2[0x4d] = 0;
      param_2[0x4e] = 0;
      param_2[0x4f] = 0;
      pbVar21 = param_2;
      while ((uVar18 & 8) == 0) {
        pbVar43 = *(byte **)(pbVar21 + 0x50);
        *pbVar21 = 0x86;
        uVar18 = *(uint *)(pbVar43 + 4);
        if ((uVar18 & 0x2000) == 0) {
          pbVar43[0x58] = 0;
          pbVar43[0x59] = 0;
          pbVar43[0x5a] = 0;
          pbVar43[0x5b] = 0;
          pbVar43[0x5c] = 0;
          pbVar43[0x5d] = 0;
          pbVar43[0x5e] = 0;
          pbVar43[0x5f] = 0;
          sqlite3VdbeExplain(param_1,1,"SETUP");
          iVar17 = sqlite3Select(param_1,pbVar43,&local_68);
          *(byte **)(pbVar43 + 0x58) = param_2;
          if (iVar17 == 0) {
            local_f4 = *(int *)(lVar29 + 0x98);
            if (local_f4 < *(int *)(lVar29 + 0x9c)) {
              *(int *)(lVar29 + 0x98) = local_f4 + 1;
              lVar32 = (long)local_f4;
              lVar22 = *(long *)(lVar29 + 0x90);
              *(undefined4 *)(lVar22 + 0xc + lVar32 * 0x18) = 0;
              *(undefined8 *)(lVar22 + 0x10 + lVar32 * 0x18) = 0;
              *(undefined4 *)(lVar22 + lVar32 * 0x18) = 0x26;
              *(ulong *)(lVar22 + 4 + lVar32 * 0x18) = CONCAT44(iVar38,iVar20);
            }
            else {
              local_f4 = growOp3(lVar29,0x26,iVar20,iVar38,0);
            }
            sqlite3VdbeAddOp3(lVar29,0x86,iVar35,0,0);
            if (piVar23 == (int *)0x0) {
              sqlite3VdbeAddOp3(lVar29,0x84,iVar20,iVar14,0);
            }
            else {
              sqlite3VdbeAddOp3(lVar29,0x5c,iVar20,*piVar23 + 1,iVar14);
            }
            sqlite3VdbeAddOp3(lVar29,0x80,iVar20,0,0);
            iVar20 = *(int *)((long)param_1 + 0x44);
            uVar18 = iVar20 - 1;
            *(uint *)((long)param_1 + 0x44) = uVar18;
            if (0 < iVar11) {
              sqlite3VdbeAddOp3(lVar29,0x31,iVar11,uVar18,1);
            }
            uVar42 = (ulong)uVar18;
            local_c8 = CONCAT71(local_c8._1_7_,cVar34);
            local_c8 = CONCAT44(iVar15,(undefined4)local_c8);
            uStack_bc = uVar5;
            uStack_b8 = local_148._4_4_;
            selectInnerLoop(param_1,param_2,iVar35,0,0,&local_c8,uVar42,iVar38);
            uVar25 = CONCAT44(uStack_b8,uStack_bc);
            if (iVar19 != 0) {
              sqlite3VdbeAddOp3(lVar29,0x3c,iVar19,iVar38,0,uVar42);
            }
            lVar22 = *(long *)(lVar29 + 0x18);
            if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
              resizeResolveLabel(lVar22,lVar29);
            }
            else {
              *(undefined4 *)(*(long *)(lVar22 + 0x50) + (long)-iVar20 * 4) =
                   *(undefined4 *)(lVar29 + 0x98);
            }
            pbVar21[0x50] = 0;
            pbVar21[0x51] = 0;
            pbVar21[0x52] = 0;
            pbVar21[0x53] = 0;
            pbVar21[0x54] = 0;
            pbVar21[0x55] = 0;
            pbVar21[0x56] = 0;
            pbVar21[0x57] = 0;
            sqlite3VdbeExplain(param_1,1,"RECURSIVE STEP");
            sqlite3Select(param_1,param_2,&local_68);
            *(byte **)(pbVar21 + 0x50) = pbVar43;
            sqlite3VdbeGoto_isra_0(lVar29,local_f4);
            lVar22 = *(long *)(lVar29 + 0x18);
            if (*(int *)(lVar22 + 0x44) + *(int *)(lVar22 + 0x48) < 0) {
              resizeResolveLabel(lVar22,lVar29);
            }
            else {
              *(undefined4 *)(*(long *)(lVar22 + 0x50) + (long)-iVar36 * 4) =
                   *(undefined4 *)(lVar29 + 0x98);
            }
          }
          goto LAB_0048392f;
        }
        pbVar21 = pbVar43;
      }
      sqlite3ErrorMsg(param_1,"recursive aggregate queries not supported");
LAB_0048392f:
      local_148 = uVar25;
      if (*(long *)(param_2 + 0x48) != 0) {
        exprListDeleteNN(*param_1);
      }
      *(int **)(param_2 + 0x48) = piVar23;
      *(undefined8 *)(param_2 + 0x60) = uVar4;
      uVar25 = local_148;
    }
  }
  else {
    uStack_bc = uVar13;
    sqlite3ErrorMsg(param_1,"cannot use window functions in recursive queries");
  }
  local_148 = uVar25;
  if (((int)param_1[6] == 0) && ((param_2[4] & 0x20) != 0)) {
    iVar15 = **(int **)(param_2 + 0x20);
    piVar31 = (int *)sqlite3KeyInfoAlloc(lVar3,iVar15,1);
    if (piVar31 == (int *)0x0) {
      *(undefined8 *)(param_3 + 0xc) = local_148;
LAB_004845aa:
      uVar18 = 7;
      goto LAB_004828e0;
    }
    local_130 = (undefined8 *)0x0;
    uVar18 = 0;
LAB_0048435e:
    if (0 < iVar15) {
      iVar36 = 0;
      plVar41 = (long *)(piVar31 + 8);
      do {
        if ((*(long *)(param_2 + 0x50) == 0) ||
           (lVar29 = multiSelectCollSeq(param_1,*(long *)(param_2 + 0x50),iVar36), lVar29 == 0)) {
          if (**(int **)(param_2 + 0x20) <= iVar36) {
            *plVar41 = 0;
            lVar29 = *(long *)(lVar3 + 0x10);
            goto LAB_004843a7;
          }
          lVar29 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                               (*(int **)(param_2 + 0x20) + (long)iVar36 * 6 + 2));
          *plVar41 = lVar29;
          if (lVar29 == 0) {
            lVar29 = *(long *)(lVar3 + 0x10);
            goto LAB_004843a7;
          }
        }
        else {
LAB_004843a7:
          *plVar41 = lVar29;
        }
        iVar36 = iVar36 + 1;
        plVar41 = plVar41 + 1;
      } while (iVar36 != iVar15);
    }
    do {
      pbVar21 = param_2 + 0x14;
      do {
        iVar36 = *(int *)pbVar21;
        if (iVar36 < 0) break;
        puVar30 = &dummy_68;
        if (*(char *)(*plVar27 + 99) == '\0') {
          puVar30 = (undefined1 *)(plVar27[0x12] + (long)iVar36 * 0x18);
        }
        pbVar43 = pbVar21 + 4;
        *(int *)(puVar30 + 8) = iVar15;
        *piVar31 = *piVar31 + 1;
        sqlite3VdbeChangeP4(plVar27,iVar36,piVar31,0xfffffff7);
        pbVar21[0] = 0xff;
        pbVar21[1] = 0xff;
        pbVar21[2] = 0xff;
        pbVar21[3] = 0xff;
        pbVar21 = pbVar43;
      } while (pbVar43 != param_2 + 0x1c);
      param_2 = *(byte **)(param_2 + 0x50);
    } while (param_2 != (byte *)0x0);
    *piVar31 = *piVar31 + -1;
    if (*piVar31 == 0) {
      sqlite3DbFreeNN(*(undefined8 *)(piVar31 + 4),piVar31);
    }
LAB_00483e08:
    *(undefined8 *)(param_3 + 0xc) = local_148;
    if (local_130 != (undefined8 *)0x0) {
      if (*param_1 == 0) {
        plVar27 = (long *)sqlite3Malloc(0x18);
      }
      else {
        plVar27 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
      }
      if (plVar27 == (long *)0x0) {
        clearSelect(*param_1,local_130,1);
      }
      else {
        *plVar27 = param_1[0x30];
        param_1[0x30] = (long)plVar27;
        plVar27[1] = (long)local_130;
        plVar27[2] = (long)sqlite3SelectDelete;
      }
    }
    goto LAB_004828e0;
  }
  goto LAB_004828c9;
  while( true ) {
    *(short *)(pbVar21 + 2) = (short)iVar36;
    pbVar21 = *(byte **)(pbVar21 + 0x58);
    iVar15 = local_c8._4_4_;
    cVar34 = (char)local_c8;
    if (pbVar21 == (byte *)0x0) break;
LAB_004836b0:
    local_c8 = CONCAT71(local_c8._1_7_,cVar34);
    uStack_bc = (undefined4)uVar25;
    uStack_b8 = (undefined4)((ulong)uVar25 >> 0x20);
    local_c8 = CONCAT44(iVar15,(undefined4)local_c8);
    selectInnerLoop(param_1,pbVar21,0xffffffff,0,0,&local_c8,1,1);
    uVar25 = CONCAT44(uStack_b8,uStack_bc);
    if (lVar22 != 0) break;
  }
  local_148 = uVar25;
LAB_004828c9:
  uVar18 = 0;
  *(undefined8 *)(param_3 + 0xc) = local_148;
LAB_004828e0:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar18;
}

