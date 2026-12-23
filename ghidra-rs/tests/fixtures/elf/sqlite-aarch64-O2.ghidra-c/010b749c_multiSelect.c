
uint multiSelect(long *param_1,byte *param_2,undefined8 *param_3)

{
  int iVar1;
  int iVar2;
  undefined4 uVar3;
  int iVar4;
  byte bVar5;
  short sVar6;
  uint uVar7;
  int iVar8;
  int iVar9;
  undefined4 uVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  int *piVar17;
  undefined8 uVar18;
  undefined8 uVar19;
  char *pcVar20;
  byte *pbVar21;
  int *piVar22;
  ushort *puVar23;
  undefined4 *puVar24;
  undefined1 *puVar25;
  undefined4 *puVar26;
  uint *puVar27;
  int *piVar28;
  undefined8 *puVar29;
  long *plVar30;
  short sVar31;
  byte *pbVar32;
  ulong uVar33;
  ulong uVar34;
  ulong uVar35;
  ulong uVar36;
  ushort *puVar37;
  uint uVar38;
  long lVar39;
  ulong uVar40;
  int iVar41;
  long *plVar42;
  usize uVar43;
  long lVar44;
  undefined1 uVar45;
  long lVar46;
  int *piVar47;
  char cVar48;
  ushort uVar49;
  ushort uVar50;
  ushort uVar51;
  ushort uVar52;
  ushort uVar53;
  ushort uVar54;
  ushort uVar55;
  int local_140;
  undefined8 local_138;
  int local_120;
  int local_110;
  undefined8 local_f0;
  undefined4 uStack_e8;
  undefined4 uStack_e4;
  undefined4 uStack_e0;
  undefined4 uStack_dc;
  undefined8 uStack_d8;
  undefined8 local_d0;
  undefined1 local_c8 [4];
  int local_c4;
  undefined8 local_c0;
  undefined4 local_b8;
  undefined8 local_b0;
  int local_a0;
  int local_9c;
  undefined8 local_98;
  undefined4 local_90;
  undefined8 local_88;
  int *local_80;
  
  local_f0 = *param_3;
  uStack_d8 = param_3[3];
  local_d0 = param_3[4];
  plVar42 = (long *)param_1[2];
  lVar44 = *param_1;
  lVar39 = *(long *)(param_2 + 0x50);
  uStack_e8 = (undefined4)param_3[1];
  uStack_e4 = (undefined4)((ulong)param_3[1] >> 0x20);
  uStack_e0 = (undefined4)param_3[2];
  uStack_dc = (undefined4)((ulong)param_3[2] >> 0x20);
  if (plVar42 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(lVar44 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar42 = (long *)sqlite3VdbeCreate(param_1);
  }
  cVar48 = (char)local_f0;
  if ((char)local_f0 == '\f') {
    iVar8 = (int)plVar42[0x13];
    uVar10 = **(undefined4 **)(param_2 + 0x20);
    if (iVar8 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar8 + 1;
      *puVar26 = 0x73;
      puVar26[1] = local_f0._4_4_;
      puVar26[2] = uVar10;
      puVar26[3] = 0;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x73,local_f0._4_4_,uVar10,0);
    }
    cVar48 = '\x0e';
    local_f0 = CONCAT71(local_f0._1_7_,0xe);
  }
  if ((*(uint *)(param_2 + 4) >> 10 & 1) != 0) {
    lVar46 = *(long *)(param_2 + 0x60);
    if (*(long *)(param_2 + 0x70) == 0) {
      iVar8 = 1;
      pbVar21 = param_2;
      do {
        pbVar32 = *(byte **)(pbVar21 + 0x50);
        if (pbVar32 == (byte *)0x0) {
          pcVar20 = "";
          if (iVar8 != 1) {
            pcVar20 = "S";
          }
          sqlite3VdbeExplain(param_1,0,"SCAN %d CONSTANT ROW%s",iVar8,pcVar20);
          goto LAB_010b790c;
        }
        iVar8 = iVar8 + (uint)(lVar46 == 0);
        pbVar21 = pbVar32;
      } while (*(long *)(pbVar32 + 0x70) == 0);
    }
  }
  if ((*(uint *)(param_2 + 4) >> 0xd & 1) != 0) {
    pbVar21 = param_2;
    do {
      if ((pbVar21[5] >> 5 & 1) == 0) {
        if (*(long *)(param_2 + 0x70) != 0) {
          sqlite3ErrorMsg(param_1,"cannot use window functions in recursive queries");
          goto LAB_010b8cec;
        }
        puVar27 = *(uint **)(param_2 + 0x28);
        lVar39 = *param_1;
        lVar46 = param_1[2];
        uVar10 = **(undefined4 **)(param_2 + 0x20);
        if (((*(code **)(lVar39 + 0x1f0) != (code *)0x0) && (*(char *)(lVar39 + 0xc5) == '\0')) &&
           (*(char *)((long)param_1 + 0x10c) == '\0')) {
          uVar7 = (**(code **)(lVar39 + 0x1f0))
                            (*(undefined8 *)(lVar39 + 0x1f8),0x21,0,0,0,param_1[0x2a]);
          if (uVar7 == 1) {
            uVar10 = 0x17;
            pcVar20 = "not authorized";
          }
          else {
            if ((uVar7 & 0xfffffffd) == 0) {
              if (uVar7 == 0) goto LAB_010b7970;
              goto LAB_010b8cec;
            }
            uVar10 = 1;
            pcVar20 = "authorizer malfunction";
          }
          sqlite3ErrorMsg(param_1,pcVar20);
          *(undefined4 *)(param_1 + 3) = uVar10;
          goto LAB_010b8cec;
        }
LAB_010b7970:
        iVar16 = *(int *)((long)param_1 + 0x44) + -1;
        *(int *)((long)param_1 + 0x44) = iVar16;
        param_2[2] = 0x40;
        param_2[3] = 1;
        computeLimitRegisters(param_1,param_2);
        uVar18 = *(undefined8 *)(param_2 + 0x60);
        param_2[0x60] = 0;
        param_2[0x61] = 0;
        param_2[0x62] = 0;
        param_2[99] = 0;
        param_2[100] = 0;
        param_2[0x65] = 0;
        param_2[0x66] = 0;
        param_2[0x67] = 0;
        iVar8 = *(int *)(param_2 + 8);
        uVar3 = *(undefined4 *)(param_2 + 0xc);
        param_2[8] = 0;
        param_2[9] = 0;
        param_2[10] = 0;
        param_2[0xb] = 0;
        param_2[0xc] = 0;
        param_2[0xd] = 0;
        param_2[0xe] = 0;
        param_2[0xf] = 0;
        uVar7 = *puVar27;
        uVar40 = (ulong)uVar7;
        if ((int)uVar7 < 1) goto LAB_010b79d4;
        puVar27 = puVar27 + 0x12;
        goto LAB_010b79c0;
      }
      pbVar21 = *(byte **)(pbVar21 + 0x50);
    } while (pbVar21 != (byte *)0x0);
  }
  piVar47 = *(int **)(param_2 + 0x48);
  if (piVar47 != (int *)0x0) {
    iVar16 = *(int *)((long)param_1 + 0x44);
    lVar39 = *param_1;
    plVar42 = (long *)param_1[2];
    iVar15 = iVar16 + -2;
    *(int *)((long)param_1 + 0x44) = iVar15;
    lVar44 = *(long *)(param_2 + 0x50);
    iVar8 = *piVar47;
    uVar7 = (uint)*param_2;
    if ((uVar7 != 0x86) && (*(char *)(lVar39 + 99) == '\0')) {
      uVar38 = 1;
      do {
        if (**(int **)(param_2 + 0x20) < (int)uVar38) break;
        if (iVar8 < 1) {
          iVar13 = 0;
LAB_010b7a6c:
          if (iVar13 == iVar8) goto LAB_010b7a74;
        }
        else {
          iVar13 = 0;
          puVar23 = (ushort *)(piVar47 + 7);
          do {
            if (uVar38 == *puVar23) goto LAB_010b7a6c;
            iVar13 = iVar13 + 1;
            puVar23 = puVar23 + 0xc;
          } while (iVar8 != iVar13);
LAB_010b7a74:
          puVar29 = (undefined8 *)sqlite3DbMallocRawNN(lVar39,0x49);
          if (puVar29 == (undefined8 *)0x0) {
            return 7;
          }
          *(undefined1 *)(puVar29 + 9) = 0;
          puVar29[8] = 0;
          puVar29[1] = 0;
          *puVar29 = 0;
          puVar29[3] = 0;
          puVar29[2] = 0;
          puVar29[1] = puVar29 + 9;
          puVar29[5] = 0;
          puVar29[4] = 0;
          puVar29[7] = 0;
          puVar29[6] = 0;
          *(undefined1 *)puVar29 = 0x9a;
          *(undefined2 *)((long)puVar29 + 0x32) = 0xffff;
          *(undefined4 *)(puVar29 + 5) = 1;
          *(undefined4 *)((long)puVar29 + 4) = 0x400;
          *(uint *)(puVar29 + 1) = uVar38;
          if (piVar47 == (int *)0x0) {
            piVar47 = (int *)sqlite3ExprListAppendNew(*param_1,puVar29);
LAB_010b7ae4:
            *(int **)(param_2 + 0x48) = piVar47;
            if (piVar47 == (int *)0x0) goto LAB_010b7a20;
          }
          else {
            iVar13 = *piVar47;
            if (piVar47[1] <= iVar13) {
              piVar47 = (int *)sqlite3ExprListAppendGrow(*param_1,piVar47);
              goto LAB_010b7ae4;
            }
            piVar17 = piVar47 + (long)iVar13 * 6 + 2;
            *piVar47 = iVar13 + 1;
            piVar17[2] = 0;
            piVar17[3] = 0;
            piVar17[4] = 0;
            piVar17[5] = 0;
            *(undefined8 **)piVar17 = puVar29;
            *(int **)(param_2 + 0x48) = piVar47;
          }
          lVar46 = (long)iVar8;
          iVar8 = iVar8 + 1;
          *(short *)(piVar47 + lVar46 * 6 + 7) = (short)uVar38;
        }
LAB_010b7a20:
        uVar38 = uVar38 + 1;
      } while (*(char *)(lVar39 + 99) == '\0');
    }
    uVar38 = iVar8 + 1;
    uVar40 = (ulong)uVar38;
    piVar17 = (int *)sqlite3DbMallocRawNN
                               (lVar39,-(ulong)(uVar38 >> 0x1f) & 0xfffffffc00000000 | uVar40 << 2);
    if (piVar17 == (int *)0x0) {
      local_138 = 0;
    }
    else {
      *piVar17 = iVar8;
      if (0 < iVar8) {
        piVar22 = piVar47 + 2;
        if ((uVar38 < 0x11) ||
           ((piVar17 + 1 < (int *)((long)piVar47 + (ulong)uVar38 * 0x18 + -0x12) &&
            (piVar47 + 7 < piVar17 + uVar40)))) {
          uVar33 = 1;
        }
        else {
          uVar34 = uVar40 - 1;
          uVar35 = uVar34 & 0xfffffffffffffff8;
          puVar23 = (ushort *)(piVar47 + 0x19);
          uVar36 = uVar34 & 0xfffffffffffffff8;
          piVar22 = piVar22 + uVar35 * 6;
          uVar33 = uVar35 | 1;
          piVar28 = piVar17 + 1;
          do {
            uVar49 = puVar23[0xc];
            uVar53 = puVar23[-0x24];
            uVar36 = uVar36 - 8;
            uVar50 = puVar23[0x18];
            uVar54 = puVar23[-0x18];
            puVar37 = puVar23 + -0xc;
            uVar51 = puVar23[0x24];
            uVar52 = puVar23[0x30];
            uVar55 = *puVar23;
            puVar23 = puVar23 + 0x60;
            *(ulong *)(piVar28 + 2) = CONCAT44(uVar55 - 1,*puVar37 - 1);
            *(ulong *)piVar28 =
                 CONCAT26((short)(uVar54 - 1 >> 0x10),CONCAT24((short)(uVar54 - 1),uVar53 - 1));
            *(ulong *)(piVar28 + 6) = CONCAT44(uVar52 - 1,uVar51 - 1);
            *(ulong *)(piVar28 + 4) = CONCAT44(uVar50 - 1,uVar49 - 1);
            piVar28 = piVar28 + 8;
          } while (uVar36 != 0);
          if (uVar34 == uVar35) goto LAB_010b769c;
        }
        lVar46 = uVar40 - uVar33;
        puVar23 = (ushort *)(piVar22 + 5);
        piVar22 = piVar17 + uVar33;
        do {
          lVar46 = lVar46 + -1;
          *piVar22 = *puVar23 - 1;
          puVar23 = puVar23 + 0xc;
          piVar22 = piVar22 + 1;
        } while (lVar46 != 0);
      }
LAB_010b769c:
      local_138 = multiSelectOrderByKeyInfo(param_1,param_2);
    }
    *(int **)(param_2 + 0x48) = piVar47;
    uVar18 = sqlite3ExprListDup(*param_1,piVar47,0);
    *(undefined8 *)(lVar44 + 0x48) = uVar18;
    if (uVar7 == 0x86) {
      local_120 = 0;
      puVar26 = (undefined4 *)0x0;
    }
    else {
      uVar38 = **(uint **)(param_2 + 0x20);
      local_120 = (int)param_1[7] + 1;
      iVar13 = uVar38 + 1;
      *(int *)(param_1 + 7) = (int)param_1[7] + iVar13;
      iVar11 = (int)plVar42[0x13];
      if (iVar11 < *(int *)((long)plVar42 + 0x9c)) {
        puVar29 = (undefined8 *)(plVar42[0x12] + (long)iVar11 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar11 + 1;
        *puVar29 = 0x46;
        *(int *)(puVar29 + 1) = local_120;
        *(undefined4 *)((long)puVar29 + 0xc) = 0;
        puVar29[2] = 0;
      }
      else {
        growOp3(plVar42,0x46,0,local_120,0);
      }
      uVar43 = (usize)(iVar13 * 9 + -8);
      puVar26 = (undefined4 *)sqlite3DbMallocRawNN(lVar39,uVar43 + 0x28);
      if (puVar26 == (undefined4 *)0x0) {
        if ((*(char *)(lVar39 + 99) == '\0') && (*(char *)(lVar39 + 100) == '\0')) {
          *(undefined1 *)(lVar39 + 99) = 1;
          if (0 < *(int *)(lVar39 + 0xdc)) {
            *(undefined4 *)(lVar39 + 400) = 1;
          }
          *(undefined2 *)(lVar39 + 0x19c) = 0;
          *(int *)(lVar39 + 0x198) = *(int *)(lVar39 + 0x198) + 1;
          if (*(long *)(lVar39 + 0x158) != 0) {
            puVar26 = (undefined4 *)0x0;
            *(undefined4 *)(*(long *)(lVar39 + 0x158) + 0x18) = 7;
            goto LAB_010b7b9c;
          }
        }
        puVar26 = (undefined4 *)0x0;
      }
      else {
        *(short *)((long)puVar26 + 6) = (short)uVar38;
        *(short *)(puVar26 + 2) = (short)iVar13;
        *(undefined4 **)(puVar26 + 6) = puVar26 + (long)iVar13 * 2 + 8;
        uVar45 = *(undefined1 *)(lVar39 + 0x60);
        *(long *)(puVar26 + 4) = lVar39;
        *(undefined1 *)(puVar26 + 1) = uVar45;
        *puVar26 = 1;
        fastMemset((____u8)(puVar26 + 10),0,uVar43);
        if (0 < (int)uVar38) {
          uVar40 = 0;
          do {
            uVar18 = multiSelectCollSeq(param_1,param_2,uVar40 & 0xffffffff);
            lVar46 = *(long *)(puVar26 + 6);
            *(undefined8 *)(puVar26 + uVar40 * 2 + 8) = uVar18;
            *(undefined1 *)(lVar46 + uVar40) = 0;
            uVar40 = uVar40 + 1;
          } while (uVar38 != uVar40);
        }
      }
    }
LAB_010b7b9c:
    iVar11 = local_120;
    param_2[0x50] = 0;
    param_2[0x51] = 0;
    param_2[0x52] = 0;
    param_2[0x53] = 0;
    param_2[0x54] = 0;
    param_2[0x55] = 0;
    param_2[0x56] = 0;
    param_2[0x57] = 0;
    iVar13 = iVar16 + -1;
    *(undefined8 *)(lVar44 + 0x58) = 0;
    sqlite3ResolveOrderGroupBy(param_1,param_2,*(undefined8 *)(param_2 + 0x48),"ORDER");
    if (*(long *)(lVar44 + 0x50) == 0) {
      sqlite3ResolveOrderGroupBy(param_1,lVar44,*(undefined8 *)(lVar44 + 0x48),"ORDER");
    }
    computeLimitRegisters(param_1,param_2,iVar16 + -1);
    iVar12 = 0;
    if (uVar7 == 0x86) {
      iVar4 = *(int *)(param_2 + 8);
      iVar41 = 0;
      if (iVar4 != 0) {
        iVar41 = (int)param_1[7] + 2;
        iVar12 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar41;
        iVar1 = (int)plVar42[0x13];
        if (*(int *)(param_2 + 0xc) != 0) {
          iVar4 = *(int *)(param_2 + 0xc) + 1;
        }
        if (iVar1 < *(int *)((long)plVar42 + 0x9c)) {
          puVar24 = (undefined4 *)(plVar42[0x12] + (long)iVar1 * 0x18);
          *(int *)(plVar42 + 0x13) = iVar1 + 1;
          *puVar24 = 0x4e;
          puVar24[1] = iVar4;
          puVar24[2] = iVar12;
          puVar24[3] = 0;
          *(undefined8 *)(puVar24 + 4) = 0;
        }
        else {
          growOp3(plVar42,0x4e,iVar4,iVar12,0);
        }
        iVar4 = (int)plVar42[0x13];
        if (*(int *)((long)plVar42 + 0x9c) <= iVar4) {
          growOp3(plVar42,0x4e,iVar12,iVar41,0);
          lVar46 = *(long *)(param_2 + 0x60);
          goto joined_r0x010b8190;
        }
        puVar24 = (undefined4 *)(plVar42[0x12] + (long)iVar4 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar4 + 1;
        *puVar24 = 0x4e;
        puVar24[1] = iVar12;
        puVar24[2] = iVar41;
        puVar24[3] = 0;
        *(undefined8 *)(puVar24 + 4) = 0;
      }
      lVar46 = *(long *)(param_2 + 0x60);
    }
    else {
      iVar41 = 0;
      lVar46 = *(long *)(param_2 + 0x60);
    }
joined_r0x010b8190:
    if (lVar46 != 0) {
      sqlite3ExprDeleteNN(lVar39);
    }
    param_2[0x60] = 0;
    param_2[0x61] = 0;
    param_2[0x62] = 0;
    param_2[99] = 0;
    param_2[100] = 0;
    param_2[0x65] = 0;
    param_2[0x66] = 0;
    param_2[0x67] = 0;
    iVar14 = (int)param_1[7];
    local_a0 = CONCAT31(local_a0._1_3_,0xd);
    local_c8[0] = 0xd;
    iVar4 = iVar14 + 4;
    iVar1 = iVar14 + 2;
    iVar2 = iVar14 + 1;
    local_9c = iVar14 + 1;
    *(int *)(param_1 + 7) = iVar14 + 4;
    local_c4 = iVar14 + 2;
    local_88 = 0;
    local_98 = 0;
    local_90 = 0;
    local_b0 = 0;
    local_c0 = 0;
    local_b8 = 0;
    if ((byte)(*param_2 + 0x7a) < 3) {
      pcVar20 = (&PTR_s_UNION_ALL_01108000)[(byte)(*param_2 + 0x7a)];
    }
    else {
      pcVar20 = "UNION";
    }
    sqlite3VdbeExplain(param_1,1,"MERGE (%s)",pcVar20);
    iVar9 = (int)plVar42[0x13];
    if (iVar9 < *(int *)((long)plVar42 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar42[0x12] + (long)iVar9 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar9 + 1;
      *puVar24 = 0xd;
      puVar24[1] = iVar14 + 1;
      puVar24[2] = 0;
      puVar24[3] = iVar9 + 1;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      iVar9 = growOp3(plVar42,0xd,iVar14 + 1,0);
    }
    *(int *)(lVar44 + 8) = iVar12;
    sqlite3VdbeExplain(param_1,1,&DAT_0100457c);
    sqlite3Select(param_1,lVar44,&local_a0);
    iVar12 = (int)plVar42[0x13];
    if (iVar12 < *(int *)((long)plVar42 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar42[0x12] + (long)iVar12 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar12 + 1;
      *puVar24 = 0x43;
      puVar24[1] = iVar14 + 1;
      *(undefined8 *)(puVar24 + 2) = 0;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x43,iVar14 + 1,0,0);
    }
    lVar46 = plVar42[3];
    *(undefined1 *)(lVar46 + 0x1f) = 0;
    *(undefined4 *)(lVar46 + 0x28) = 0;
    local_140 = (int)plVar42[0x13];
    if (*(char *)(*plVar42 + 99) == '\0') {
      iVar12 = local_140 + -1;
      if (-1 < iVar9) {
        iVar12 = iVar9;
      }
      puVar25 = (undefined1 *)(plVar42[0x12] + (long)iVar12 * 0x18);
    }
    else {
      puVar25 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar25 + 8) = local_140;
    iVar14 = iVar14 + 3;
    if (local_140 < *(int *)((long)plVar42 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar42[0x12] + (long)local_140 * 0x18);
      *(int *)(plVar42 + 0x13) = local_140 + 1;
      *puVar24 = 0xd;
      puVar24[1] = iVar1;
      puVar24[2] = 0;
      puVar24[3] = local_140 + 1;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      local_140 = growOp3(plVar42,0xd,iVar1,0);
    }
    uVar18 = *(undefined8 *)(param_2 + 8);
    *(int *)(param_2 + 8) = iVar41;
    param_2[0xc] = 0;
    param_2[0xd] = 0;
    param_2[0xe] = 0;
    param_2[0xf] = 0;
    sqlite3VdbeExplain(param_1,1,"RIGHT");
    sqlite3Select(param_1,param_2,local_c8);
    *(undefined8 *)(param_2 + 8) = uVar18;
    iVar12 = (int)plVar42[0x13];
    if (iVar12 < *(int *)((long)plVar42 + 0x9c)) {
      puVar24 = (undefined4 *)(plVar42[0x12] + (long)iVar12 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar12 + 1;
      *puVar24 = 0x43;
      puVar24[1] = iVar1;
      *(undefined8 *)(puVar24 + 2) = 0;
      *(undefined8 *)(puVar24 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x43,iVar1,0,0);
    }
    lVar46 = plVar42[3];
    *(undefined1 *)(lVar46 + 0x1f) = 0;
    *(undefined4 *)(lVar46 + 0x28) = 0;
    uVar10 = generateOutputSubroutine
                       (param_1,param_2,&local_a0,param_3,iVar14,local_120,puVar26,iVar16 + -1);
    local_120 = 0;
    if (uVar7 - 0x85 < 2) {
      local_120 = generateOutputSubroutine
                            (param_1,param_2,local_c8,param_3,iVar4,iVar11,puVar26,iVar16 + -1);
    }
    sqlite3KeyInfoUnref(puVar26);
    if (uVar7 - 0x87 < 2) {
      local_110 = iVar16 + -1;
      iVar11 = iVar16 + -1;
      if (uVar7 != 0x88) goto LAB_010b8358;
      if (*(short *)(lVar44 + 2) < *(short *)(param_2 + 2)) {
        *(short *)(param_2 + 2) = *(short *)(lVar44 + 2);
      }
      iVar11 = iVar16 + -1;
      iVar12 = iVar16 + -1;
      local_110 = iVar13;
    }
    else {
      local_110 = (int)plVar42[0x13];
      if (local_110 < *(int *)((long)plVar42 + 0x9c)) {
        puVar26 = (undefined4 *)(plVar42[0x12] + (long)local_110 * 0x18);
        *(int *)(plVar42 + 0x13) = local_110 + 1;
        *(undefined8 *)(puVar26 + 4) = 0;
        *puVar26 = 0xc;
        puVar26[1] = iVar4;
        puVar26[2] = local_120;
        puVar26[3] = 0;
      }
      else {
        local_110 = growOp3(plVar42,0xc,iVar4,local_120,0);
      }
      iVar11 = (int)plVar42[0x13];
      if (iVar11 < *(int *)((long)plVar42 + 0x9c)) {
        puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar11 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar11 + 1;
        *puVar26 = 0xe;
        puVar26[1] = iVar1;
        *(undefined8 *)(puVar26 + 4) = 0;
        puVar26[2] = iVar13;
        puVar26[3] = 0;
      }
      else {
        iVar11 = growOp3(plVar42,0xe,iVar1,iVar16 + -1,0);
      }
      iVar12 = (int)plVar42[0x13];
      if (iVar12 < *(int *)((long)plVar42 + 0x9c)) {
        puVar29 = (undefined8 *)(plVar42[0x12] + (long)iVar12 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar12 + 1;
        *puVar29 = 0xb;
        *(int *)(puVar29 + 1) = local_110;
        *(undefined4 *)((long)puVar29 + 0xc) = 0;
        puVar29[2] = 0;
      }
      else {
        growOp3(plVar42,0xb,0,local_110,0);
      }
      sVar31 = *(short *)(param_2 + 2);
      sVar6 = *(short *)(lVar44 + 2);
      iVar9 = (int)sVar6;
      iVar41 = (int)sVar31;
      iVar12 = (int)sVar31;
      if (sVar31 < iVar9) {
        sVar31 = sVar6;
        if ((int)sVar6 <= iVar41 + 0x31) {
          if (iVar12 + 0x1f < (int)sVar6) {
            sVar31 = sVar6 + 1;
          }
          else {
            sVar31 = sVar6 + (ushort)(byte)sqlite3LogEstAdd_x[sVar6 - iVar12];
          }
        }
      }
      else if (iVar12 <= iVar9 + 0x31) {
        if (sVar6 + 0x1f < iVar12) {
          sVar31 = sVar31 + 1;
        }
        else {
          sVar31 = sVar31 + (ushort)(byte)sqlite3LogEstAdd_x[sVar31 - iVar9];
        }
      }
      *(short *)(param_2 + 2) = sVar31;
LAB_010b8358:
      iVar12 = (int)plVar42[0x13];
      if (iVar12 < *(int *)((long)plVar42 + 0x9c)) {
        puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar12 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar12 + 1;
        *puVar26 = 0xc;
        puVar26[1] = iVar14;
        puVar26[2] = uVar10;
        puVar26[3] = 0;
        *(undefined8 *)(puVar26 + 4) = 0;
      }
      else {
        iVar12 = growOp3(plVar42,0xc,iVar14,uVar10,0);
      }
      iVar41 = (int)plVar42[0x13];
      if (iVar41 < *(int *)((long)plVar42 + 0x9c)) {
        puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar41 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar41 + 1;
        *(undefined8 *)(puVar26 + 4) = 0;
        *puVar26 = 0xe;
        puVar26[1] = iVar2;
        puVar26[2] = iVar13;
        puVar26[3] = 0;
      }
      else {
        growOp3(plVar42,0xe,iVar2,iVar16 + -1,0);
      }
      iVar13 = (int)plVar42[0x13];
      if (iVar13 < *(int *)((long)plVar42 + 0x9c)) {
        puVar29 = (undefined8 *)(plVar42[0x12] + (long)iVar13 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar13 + 1;
        *puVar29 = 0xb;
        *(int *)(puVar29 + 1) = iVar12;
        *(undefined4 *)((long)puVar29 + 0xc) = 0;
        puVar29[2] = 0;
      }
      else {
        growOp3(plVar42,0xb,0,iVar12,0);
      }
    }
    iVar13 = (int)plVar42[0x13];
    if (iVar13 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar13 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar13 + 1;
      *puVar26 = 0xc;
      puVar26[1] = iVar14;
      puVar26[2] = uVar10;
      puVar26[3] = 0;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      iVar13 = growOp3(plVar42,0xc,iVar14,uVar10,0);
    }
    iVar41 = (int)plVar42[0x13];
    if (iVar41 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar41 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar41 + 1;
      *(undefined8 *)(puVar26 + 4) = 0;
      *puVar26 = 0xe;
      puVar26[1] = iVar2;
      puVar26[2] = local_110;
      puVar26[3] = 0;
    }
    else {
      growOp3(plVar42,0xe,iVar2,local_110,0);
    }
    iVar41 = (int)plVar42[0x13];
    iVar14 = iVar13;
    if (iVar41 < *(int *)((long)plVar42 + 0x9c)) {
      puVar29 = (undefined8 *)(plVar42[0x12] + (long)iVar41 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar41 + 1;
      *puVar29 = 0xb;
      *(int *)(puVar29 + 1) = iVar15;
      *(undefined4 *)((long)puVar29 + 0xc) = 0;
      puVar29[2] = 0;
      if (uVar7 == 0x86) goto LAB_010b8570;
LAB_010b8538:
      if (uVar7 == 0x88) {
        iVar41 = (int)plVar42[0x13];
        iVar13 = iVar13 + 1;
        goto LAB_010b8690;
      }
      iVar14 = (int)plVar42[0x13];
      if (iVar14 < *(int *)((long)plVar42 + 0x9c)) {
        puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar14 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar14 + 1;
        *(undefined8 *)(puVar26 + 4) = 0;
        *puVar26 = 0xe;
        puVar26[1] = iVar2;
        puVar26[2] = local_110;
        puVar26[3] = 0;
      }
      else {
        iVar14 = growOp3(plVar42,0xe,iVar2,local_110,0);
      }
      iVar41 = (int)plVar42[0x13];
      if (iVar41 < *(int *)((long)plVar42 + 0x9c)) {
        puVar29 = (undefined8 *)(plVar42[0x12] + (long)iVar41 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar41 + 1;
        *puVar29 = 0xb;
        *(int *)(puVar29 + 1) = iVar15;
        *(undefined4 *)((long)puVar29 + 0xc) = 0;
        puVar29[2] = 0;
      }
      else {
        growOp3(plVar42,0xb,0,iVar16 + -2,0);
      }
      iVar41 = (int)plVar42[0x13];
      if (1 < uVar7 - 0x85) goto LAB_010b8690;
    }
    else {
      growOp3(plVar42,0xb,0,iVar16 + -2,0);
      if (uVar7 != 0x86) goto LAB_010b8538;
LAB_010b8570:
      iVar41 = (int)plVar42[0x13];
    }
    if (iVar41 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar41 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar41 + 1;
      *(undefined8 *)(puVar26 + 4) = 0;
      *puVar26 = 0xc;
      puVar26[1] = iVar4;
      puVar26[2] = local_120;
      puVar26[3] = 0;
    }
    else {
      growOp3(plVar42,0xc,iVar4,local_120,0);
    }
LAB_010b8690:
    iVar4 = (int)plVar42[0x13];
    if (iVar4 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar4 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar4 + 1;
      *puVar26 = 0xe;
      puVar26[1] = iVar1;
      puVar26[2] = iVar12;
      puVar26[3] = 0;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      growOp3(plVar42,0xe,iVar1,iVar12,0);
    }
    iVar4 = (int)plVar42[0x13];
    if (iVar4 < *(int *)((long)plVar42 + 0x9c)) {
      puVar29 = (undefined8 *)(plVar42[0x12] + (long)iVar4 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar4 + 1;
      *puVar29 = 0xb;
      *(int *)(puVar29 + 1) = iVar15;
      *(undefined4 *)((long)puVar29 + 0xc) = 0;
      puVar29[2] = 0;
    }
    else {
      growOp3(plVar42,0xb,0,iVar16 + -2,0);
    }
    iVar15 = (int)plVar42[0x13];
    if (*(char *)(*plVar42 + 99) == '\0') {
      iVar4 = iVar15 + -1;
      if (-1 < local_140) {
        iVar4 = local_140;
      }
      puVar25 = (undefined1 *)(plVar42[0x12] + (long)iVar4 * 0x18);
    }
    else {
      puVar25 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar25 + 8) = iVar15;
    if (iVar15 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar15 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar15 + 1;
      *puVar26 = 0xe;
      puVar26[1] = iVar2;
      *(undefined8 *)(puVar26 + 4) = 0;
      puVar26[2] = iVar11;
      puVar26[3] = 0;
    }
    else {
      growOp3(plVar42,0xe,iVar2,iVar11,0);
    }
    iVar15 = (int)plVar42[0x13];
    if (iVar15 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar15 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar15 + 1;
      *puVar26 = 0xe;
      puVar26[1] = iVar1;
      puVar26[2] = iVar12;
      puVar26[3] = 0;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      growOp3(plVar42,0xe,iVar1,iVar12,0);
    }
    lVar46 = plVar42[3];
    if (*(int *)(lVar46 + 0x44) + *(int *)(lVar46 + 0x48) < 0) {
      resizeResolveLabel(lVar46,plVar42);
    }
    else {
      *(int *)(*(long *)(lVar46 + 0x50) + (long)(1 - iVar16) * 4) = (int)plVar42[0x13];
    }
    sqlite3VdbeAddOp4(plVar42,0x57,0,0,0,piVar17,0xfffffff1);
    sqlite3VdbeAddOp4(plVar42,0x58,local_98._4_4_,local_c0._4_4_,iVar8,local_138,0xfffffff7);
    uVar7 = *(uint *)(plVar42 + 0x13);
    if (0 < (int)uVar7) {
      *(undefined2 *)(plVar42[0x12] + (ulong)uVar7 * 0x18 + -0x16) = 1;
    }
    if ((int)uVar7 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)(int)uVar7 * 0x18);
      *(uint *)(plVar42 + 0x13) = uVar7 + 1;
      *puVar26 = 0x10;
      puVar26[1] = iVar13;
      puVar26[2] = iVar14;
      puVar26[3] = iVar41;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x10,iVar13,iVar14,iVar41);
    }
    lVar46 = plVar42[3];
    if (*(int *)(lVar46 + 0x44) + *(int *)(lVar46 + 0x48) < 0) {
      resizeResolveLabel(lVar46,plVar42);
    }
    else {
      *(int *)(*(long *)(lVar46 + 0x50) + (long)-iVar16 * 4) = (int)plVar42[0x13];
    }
    if (*(long *)(param_2 + 0x50) != 0) {
      clearSelect(lVar39,*(long *)(param_2 + 0x50),1);
    }
    *(long *)(param_2 + 0x50) = lVar44;
    *(byte **)(lVar44 + 0x58) = param_2;
    if (*(long *)(lVar44 + 0x48) != 0) {
      exprListDeleteNN(lVar39);
    }
    *(undefined8 *)(lVar44 + 0x48) = 0;
    iVar8 = (int)param_1[0x23];
    uVar10 = 0;
    if (iVar8 != 0) {
      plVar42 = (long *)param_1[2];
      if (iVar8 < 0) {
        iVar8 = (int)plVar42[0x13] + -1;
      }
      if (*(char *)(*plVar42 + 99) == '\0') {
        puVar25 = (undefined1 *)(plVar42[0x12] + (long)iVar8 * 0x18);
      }
      else {
        puVar25 = &sqlite3VdbeGetOp_dummy;
      }
      uVar10 = *(undefined4 *)(puVar25 + 8);
    }
    *(undefined4 *)(param_1 + 0x23) = uVar10;
    return (uint)((int)param_1[6] != 0);
  }
  if (*(long *)(lVar39 + 0x50) == 0) {
    sqlite3VdbeExplain(param_1,1,"COMPOUND QUERY");
    sqlite3VdbeExplain(param_1,1,"LEFT-MOST SUBQUERY");
  }
  bVar5 = *param_2;
  if ((bVar5 == 0x85) || (bVar5 == 0x87)) {
    if (cVar48 == '\x01') {
      iVar16 = local_f0._4_4_;
    }
    else {
      iVar16 = *(int *)((long)param_1 + 0x34);
      *(int *)((long)param_1 + 0x34) = iVar16 + 1;
      iVar8 = (int)plVar42[0x13];
      if (iVar8 < *(int *)((long)plVar42 + 0x9c)) {
        puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar8 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar8 + 1;
        *puVar26 = 0x73;
        puVar26[1] = iVar16;
        *(undefined8 *)(puVar26 + 2) = 0;
        *(undefined8 *)(puVar26 + 4) = 0;
      }
      else {
        iVar8 = growOp3(plVar42,0x73,iVar16,0,0);
      }
      *(int *)(param_2 + 0x14) = iVar8;
      pbVar21 = param_2;
      do {
        pbVar32 = pbVar21;
        pbVar21 = *(byte **)(pbVar32 + 0x58);
      } while (*(byte **)(pbVar32 + 0x58) != (byte *)0x0);
      *(uint *)(pbVar32 + 4) = *(uint *)(pbVar32 + 4) | 0x20;
    }
    local_88 = 0;
    local_a0._0_1_ = 1;
    local_98 = 0;
    local_90 = 0;
    local_9c = iVar16;
    uVar7 = sqlite3Select(param_1,lVar39,&local_a0);
    if (uVar7 != 0) goto LAB_010b8320;
    bVar5 = *param_2;
    uVar18 = *(undefined8 *)(param_2 + 0x60);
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
    uVar45 = 1;
    if (bVar5 == 0x87) {
      uVar45 = 2;
    }
    local_a0 = CONCAT31(local_a0._1_3_,uVar45);
    if ((byte)(bVar5 + 0x7a) < 3) {
      pcVar20 = (&PTR_s_UNION_ALL_01108000)[(byte)(bVar5 + 0x7a)];
    }
    else {
      pcVar20 = "UNION";
    }
    sqlite3VdbeExplain(param_1,1,"%s USING TEMP B-TREE",pcVar20);
    uVar7 = sqlite3Select(param_1,param_2,&local_a0);
    lVar46 = *(long *)(param_2 + 0x50);
    param_2[0x48] = 0;
    param_2[0x49] = 0;
    param_2[0x4a] = 0;
    param_2[0x4b] = 0;
    param_2[0x4c] = 0;
    param_2[0x4d] = 0;
    param_2[0x4e] = 0;
    param_2[0x4f] = 0;
    *(long *)(param_2 + 0x50) = lVar39;
    if (*param_2 == 0x85) {
      sVar31 = *(short *)(param_2 + 2);
      sVar6 = *(short *)(lVar39 + 2);
      iVar13 = (int)sVar6;
      iVar15 = (int)sVar31;
      iVar8 = (int)sVar31;
      if (sVar31 < iVar13) {
        sVar31 = sVar6;
        if ((int)sVar6 <= iVar15 + 0x31) {
          if (iVar8 + 0x1f < (int)sVar6) {
            sVar31 = sVar6 + 1;
          }
          else {
            sVar31 = sVar6 + (ushort)(byte)sqlite3LogEstAdd_x[sVar6 - iVar8];
          }
        }
      }
      else if (iVar8 <= iVar13 + 0x31) {
        if (sVar6 + 0x1f < iVar8) {
          sVar31 = sVar31 + 1;
        }
        else {
          sVar31 = sVar31 + (ushort)(byte)sqlite3LogEstAdd_x[sVar31 - iVar13];
        }
      }
      *(short *)(param_2 + 2) = sVar31;
    }
    if (*(long *)(param_2 + 0x60) != 0) {
      sqlite3ExprDeleteNN(lVar44);
    }
    *(undefined8 *)(param_2 + 0x60) = uVar18;
    param_2[8] = 0;
    param_2[9] = 0;
    param_2[10] = 0;
    param_2[0xb] = 0;
    param_2[0xc] = 0;
    param_2[0xd] = 0;
    param_2[0xe] = 0;
    param_2[0xf] = 0;
    if ((cVar48 != '\x01') && (*(char *)(lVar44 + 99) == '\0')) {
      iVar8 = *(int *)((long)param_1 + 0x44) + -1;
      iVar15 = *(int *)((long)param_1 + 0x44) + -2;
      *(int *)((long)param_1 + 0x44) = iVar15;
      computeLimitRegisters(param_1,param_2,iVar8);
      sqlite3VdbeAddOp2(plVar42,0x26,iVar16,iVar8);
      lVar39 = plVar42[0x13];
      selectInnerLoop(param_1,param_2,iVar16,0,0,&local_f0,iVar15,iVar8);
      sqlite3VdbeResolveLabel(plVar42,iVar15);
      sqlite3VdbeAddOp2(plVar42,5,iVar16,(int)lVar39);
      sqlite3VdbeResolveLabel(plVar42,iVar8);
      sqlite3VdbeAddOp2(plVar42,0x78,iVar16,0);
    }
  }
  else if (bVar5 == 0x86) {
    local_a0 = 0;
    *(undefined8 *)(lVar39 + 8) = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)(lVar39 + 0x60) = *(undefined8 *)(param_2 + 0x60);
    uVar7 = sqlite3Select(param_1,lVar39,&local_f0);
    *(undefined8 *)(lVar39 + 0x60) = 0;
    if (uVar7 != 0) goto LAB_010b8320;
    param_2[0x50] = 0;
    param_2[0x51] = 0;
    param_2[0x52] = 0;
    param_2[0x53] = 0;
    param_2[0x54] = 0;
    param_2[0x55] = 0;
    param_2[0x56] = 0;
    param_2[0x57] = 0;
    iVar8 = *(int *)(lVar39 + 8);
    *(undefined8 *)(param_2 + 8) = *(undefined8 *)(lVar39 + 8);
    if (iVar8 == 0) {
      iVar8 = 0;
    }
    else {
      iVar8 = sqlite3VdbeAddOp1(plVar42,0x14);
      if (*(int *)(param_2 + 0xc) != 0) {
        sqlite3VdbeAddOp3(plVar42,0x9e,*(undefined4 *)(param_2 + 8),*(int *)(param_2 + 0xc) + 1);
      }
    }
    sqlite3VdbeExplain(param_1,1,"UNION ALL");
    uVar7 = sqlite3Select(param_1,param_2,&local_f0);
    lVar46 = *(long *)(param_2 + 0x50);
    *(long *)(param_2 + 0x50) = lVar39;
    sVar31 = *(short *)(param_2 + 2);
    sVar6 = *(short *)(lVar39 + 2);
    iVar13 = (int)sVar6;
    iVar16 = (int)sVar31;
    iVar15 = (int)sVar31;
    if (sVar31 < iVar13) {
      sVar31 = sVar6;
      if ((int)sVar6 <= iVar16 + 0x31) {
        if (iVar15 + 0x1f < (int)sVar6) {
          sVar31 = sVar6 + 1;
        }
        else {
          sVar31 = sVar6 + (ushort)(byte)sqlite3LogEstAdd_x[sVar6 - iVar15];
        }
      }
    }
    else if (iVar15 <= iVar13 + 0x31) {
      if (sVar6 + 0x1f < iVar15) {
        sVar31 = sVar31 + 1;
      }
      else {
        sVar31 = sVar31 + (ushort)(byte)sqlite3LogEstAdd_x[sVar31 - iVar13];
      }
    }
    *(short *)(param_2 + 2) = sVar31;
    if ((((*(long *)(param_2 + 0x60) != 0) &&
         (iVar16 = sqlite3ExprIsInteger(*(undefined8 *)(*(long *)(param_2 + 0x60) + 0x10),&local_a0)
         , iVar16 != 0)) && (0 < local_a0)) &&
       (sVar31 = *(short *)(param_2 + 2), sVar6 = sqlite3LogEst(), sVar6 < sVar31)) {
      *(short *)(param_2 + 2) = sVar6;
    }
    if (iVar8 != 0) {
      iVar16 = (int)plVar42[0x13];
      if (*(char *)(*plVar42 + 99) == '\0') {
        iVar15 = iVar16 + -1;
        if (-1 < iVar8) {
          iVar15 = iVar8;
        }
        *(int *)(plVar42[0x12] + (long)iVar15 * 0x18 + 8) = iVar16;
      }
      else {
        DAT_0111a8a0 = iVar16;
      }
    }
  }
  else {
    iVar15 = *(int *)((long)param_1 + 0x34);
    iVar8 = iVar15 + 1;
    *(int *)((long)param_1 + 0x34) = iVar15 + 2;
    iVar16 = (int)plVar42[0x13];
    if (iVar16 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar16 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar16 + 1;
      *puVar26 = 0x73;
      puVar26[1] = iVar15;
      *(undefined8 *)(puVar26 + 2) = 0;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      iVar16 = growOp3(plVar42,0x73,iVar15,0,0);
    }
    *(int *)(param_2 + 0x14) = iVar16;
    pbVar21 = param_2;
    do {
      pbVar32 = pbVar21;
      pbVar21 = *(byte **)(pbVar32 + 0x58);
    } while (*(byte **)(pbVar32 + 0x58) != (byte *)0x0);
    local_88 = 0;
    local_a0 = CONCAT31(local_a0._1_3_,1);
    *(uint *)(pbVar32 + 4) = *(uint *)(pbVar32 + 4) | 0x20;
    local_98 = 0;
    local_90 = 0;
    local_9c = iVar15;
    uVar7 = sqlite3Select(param_1,lVar39,&local_a0);
    if (uVar7 != 0) {
LAB_010b8320:
      *(ulong *)((long)param_3 + 0xc) = CONCAT44(uStack_e0,uStack_e4);
      return uVar7;
    }
    iVar16 = (int)plVar42[0x13];
    if (iVar16 < *(int *)((long)plVar42 + 0x9c)) {
      puVar26 = (undefined4 *)(plVar42[0x12] + (long)iVar16 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar16 + 1;
      *puVar26 = 0x73;
      puVar26[1] = iVar8;
      *(undefined8 *)(puVar26 + 2) = 0;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      iVar16 = growOp3(plVar42,0x73,iVar8,0,0);
    }
    uVar18 = *(undefined8 *)(param_2 + 0x60);
    *(int *)(param_2 + 0x18) = iVar16;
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
    if ((byte)(*param_2 + 0x7a) < 3) {
      pcVar20 = (&PTR_s_UNION_ALL_01108000)[(byte)(*param_2 + 0x7a)];
    }
    else {
      pcVar20 = "UNION";
    }
    local_9c = iVar8;
    sqlite3VdbeExplain(param_1,1,"%s USING TEMP B-TREE",pcVar20);
    uVar7 = sqlite3Select(param_1,param_2,&local_a0);
    lVar46 = *(long *)(param_2 + 0x50);
    *(long *)(param_2 + 0x50) = lVar39;
    if (*(short *)(lVar39 + 2) < *(short *)(param_2 + 2)) {
      *(short *)(param_2 + 2) = *(short *)(lVar39 + 2);
    }
    if (*(long *)(param_2 + 0x60) != 0) {
      sqlite3ExprDeleteNN(lVar44);
    }
    *(undefined8 *)(param_2 + 0x60) = uVar18;
    if (uVar7 == 0) {
      iVar8 = *(int *)((long)param_1 + 0x44) + -1;
      iVar16 = *(int *)((long)param_1 + 0x44) + -2;
      *(int *)((long)param_1 + 0x44) = iVar16;
      computeLimitRegisters(param_1,param_2,iVar8);
      sqlite3VdbeAddOp2(plVar42,0x26,iVar15,iVar8);
      if (*(char *)((long)param_1 + 0x1f) == '\0') {
        iVar13 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar13;
      }
      else {
        bVar5 = *(char *)((long)param_1 + 0x1f) - 1;
        *(byte *)((long)param_1 + 0x1f) = bVar5;
        iVar13 = *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200);
      }
      uVar10 = sqlite3VdbeAddOp2(plVar42,0x84,iVar15,iVar13);
      sqlite3VdbeAddOp4Int(plVar42,0x1e,iVar15 + 1,iVar16,iVar13,0);
      if (iVar13 != 0) {
        bVar5 = *(byte *)((long)param_1 + 0x1f);
        if (bVar5 < 8) {
          *(byte *)((long)param_1 + 0x1f) = bVar5 + 1;
          *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200) = iVar13;
        }
      }
      selectInnerLoop(param_1,param_2,iVar15,0,0,&local_f0,iVar16,iVar8);
      sqlite3VdbeResolveLabel(plVar42,iVar16);
      sqlite3VdbeAddOp2(plVar42,5,iVar15,uVar10);
      sqlite3VdbeResolveLabel(plVar42,iVar8);
      sqlite3VdbeAddOp2(plVar42,0x78,iVar15 + 1,0);
      sqlite3VdbeAddOp2(plVar42,0x78,iVar15,0);
    }
  }
  if (*(long *)(param_2 + 0x58) == 0) {
    iVar8 = (int)param_1[0x23];
    uVar10 = 0;
    if (iVar8 != 0) {
      plVar30 = (long *)param_1[2];
      if (iVar8 < 0) {
        iVar8 = (int)plVar30[0x13] + -1;
      }
      if (*(char *)(*plVar30 + 99) == '\0') {
        puVar25 = (undefined1 *)(plVar30[0x12] + (long)iVar8 * 0x18);
      }
      else {
        puVar25 = &sqlite3VdbeGetOp_dummy;
      }
      uVar10 = *(undefined4 *)(puVar25 + 8);
    }
    *(undefined4 *)(param_1 + 0x23) = uVar10;
  }
  goto LAB_010b9250;
  while( true ) {
    *(short *)(pbVar21 + 2) = (short)iVar8;
    pbVar21 = *(byte **)(pbVar21 + 0x58);
    if (pbVar21 == (byte *)0x0) break;
LAB_010b790c:
    selectInnerLoop(param_1,pbVar21,0xffffffff,0,0,&local_f0,1,1);
    if (lVar46 != 0) break;
  }
  uVar7 = 0;
  goto LAB_010b8320;
  while( true ) {
    uVar40 = uVar40 - 1;
    puVar27 = puVar27 + 0x1c;
    if (uVar40 == 0) break;
LAB_010b79c0:
    if ((*(ushort *)((long)puVar27 + -3) >> 5 & 1) != 0) {
      uVar7 = *puVar27;
      goto LAB_010b89c8;
    }
  }
LAB_010b79d4:
  uVar7 = 0;
LAB_010b89c8:
  iVar13 = *(int *)((long)param_1 + 0x34);
  piVar47 = *(int **)(param_2 + 0x48);
  iVar15 = iVar13 + 1;
  *(int *)((long)param_1 + 0x34) = iVar15;
  if (*param_2 == 0x85) {
    uVar45 = 5;
    if (piVar47 != (int *)0x0) {
      uVar45 = 6;
    }
    *(int *)((long)param_1 + 0x34) = iVar13 + 2;
  }
  else {
    iVar15 = 0;
    uVar45 = 7;
    if (piVar47 == (int *)0x0) {
      uVar45 = 8;
    }
  }
  local_a0 = CONCAT31(local_a0._1_3_,uVar45);
  local_88 = 0;
  iVar11 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar11;
  iVar12 = *(int *)(lVar46 + 0x98);
  local_98 = 0;
  local_90 = 0;
  local_9c = iVar13;
  if (iVar12 < *(int *)(lVar46 + 0x9c)) {
    puVar26 = (undefined4 *)(*(long *)(lVar46 + 0x90) + (long)iVar12 * 0x18);
    *(int *)(lVar46 + 0x98) = iVar12 + 1;
    *puVar26 = 0x77;
    puVar26[1] = uVar7;
    puVar26[2] = iVar11;
    puVar26[3] = uVar10;
    *(undefined8 *)(puVar26 + 4) = 0;
    if (piVar47 == (int *)0x0) goto LAB_010b8ab8;
LAB_010b8a68:
    uVar19 = multiSelectOrderByKeyInfo(param_1,param_2);
    sqlite3VdbeAddOp4(lVar46,0x73,iVar13,*piVar47 + 2,0,uVar19,0xfffffff7);
    local_80 = piVar47;
  }
  else {
    growOp3(lVar46,0x77,uVar7,iVar11,uVar10);
    if (piVar47 != (int *)0x0) goto LAB_010b8a68;
LAB_010b8ab8:
    iVar12 = *(int *)(lVar46 + 0x98);
    if (iVar12 < *(int *)(lVar46 + 0x9c)) {
      puVar26 = (undefined4 *)(*(long *)(lVar46 + 0x90) + (long)iVar12 * 0x18);
      *(int *)(lVar46 + 0x98) = iVar12 + 1;
      *puVar26 = 0x73;
      puVar26[1] = iVar13;
      puVar26[2] = uVar10;
      puVar26[3] = 0;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      growOp3(lVar46,0x73,iVar13,uVar10,0);
    }
  }
  if (iVar15 == 0) {
    uVar38 = *(uint *)(param_2 + 4);
  }
  else {
    iVar12 = *(int *)(lVar46 + 0x98);
    if (iVar12 < *(int *)(lVar46 + 0x9c)) {
      puVar26 = (undefined4 *)(*(long *)(lVar46 + 0x90) + (long)iVar12 * 0x18);
      *(int *)(lVar46 + 0x98) = iVar12 + 1;
      *puVar26 = 0x73;
      puVar26[1] = iVar15;
      *(undefined8 *)(puVar26 + 2) = 0;
      *(undefined8 *)(puVar26 + 4) = 0;
    }
    else {
      iVar12 = growOp3(lVar46,0x73,iVar15,0,0);
    }
    *(int *)(param_2 + 0x14) = iVar12;
    uVar38 = *(uint *)(param_2 + 4) | 0x20;
    *(uint *)(param_2 + 4) = uVar38;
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
  do {
    pbVar32 = pbVar21;
    if ((uVar38 >> 3 & 1) != 0) {
      sqlite3ErrorMsg(param_1,"recursive aggregate queries not supported");
      goto LAB_010b8ccc;
    }
    pbVar21 = *(byte **)(pbVar32 + 0x50);
    *pbVar32 = 0x86;
    uVar38 = *(uint *)(pbVar21 + 4);
  } while ((uVar38 >> 0xd & 1) != 0);
  pbVar21[0x58] = 0;
  pbVar21[0x59] = 0;
  pbVar21[0x5a] = 0;
  pbVar21[0x5b] = 0;
  pbVar21[0x5c] = 0;
  pbVar21[0x5d] = 0;
  pbVar21[0x5e] = 0;
  pbVar21[0x5f] = 0;
  sqlite3VdbeExplain(param_1,1,"SETUP");
  iVar15 = sqlite3Select(param_1,pbVar21,&local_a0);
  *(byte **)(pbVar21 + 0x58) = param_2;
  if (iVar15 == 0) {
    uVar10 = sqlite3VdbeAddOp2(lVar46,0x26,iVar13,iVar16);
    sqlite3VdbeAddOp1(lVar46,0x86,uVar7);
    if (piVar47 == (int *)0x0) {
      sqlite3VdbeAddOp2(lVar46,0x84,iVar13,iVar11);
    }
    else {
      sqlite3VdbeAddOp3(lVar46,0x5c,iVar13,*piVar47 + 1,iVar11);
    }
    sqlite3VdbeAddOp1(lVar46,0x80,iVar13);
    iVar15 = *(int *)((long)param_1 + 0x44) + -1;
    *(int *)((long)param_1 + 0x44) = iVar15;
    codeOffset(lVar46,uVar3,iVar15);
    selectInnerLoop(param_1,param_2,uVar7,0,0,&local_f0,iVar15,iVar16);
    if (iVar8 != 0) {
      sqlite3VdbeAddOp2(lVar46,0x3c,iVar8,iVar16);
    }
    sqlite3VdbeResolveLabel(lVar46,iVar15);
    pbVar32[0x50] = 0;
    pbVar32[0x51] = 0;
    pbVar32[0x52] = 0;
    pbVar32[0x53] = 0;
    pbVar32[0x54] = 0;
    pbVar32[0x55] = 0;
    pbVar32[0x56] = 0;
    pbVar32[0x57] = 0;
    sqlite3VdbeExplain(param_1,1,"RECURSIVE STEP");
    sqlite3Select(param_1,param_2,&local_a0);
    *(byte **)(pbVar32 + 0x50) = pbVar21;
    sqlite3VdbeGoto(lVar46,uVar10);
    sqlite3VdbeResolveLabel(lVar46,iVar16);
    lVar39 = *(long *)(param_2 + 0x48);
  }
  else {
LAB_010b8ccc:
    lVar39 = *(long *)(param_2 + 0x48);
  }
  if (lVar39 != 0) {
    exprListDeleteNN(*param_1);
  }
  *(int **)(param_2 + 0x48) = piVar47;
  *(undefined8 *)(param_2 + 0x60) = uVar18;
LAB_010b8cec:
  lVar46 = 0;
  uVar7 = 0;
LAB_010b9250:
  if (((int)param_1[6] == 0) && ((param_2[4] >> 5 & 1) != 0)) {
    iVar16 = **(int **)(param_2 + 0x20);
    iVar8 = iVar16 + 1;
    uVar43 = (usize)(iVar8 + iVar16 * 8);
    piVar47 = (int *)sqlite3DbMallocRawNN(lVar44,uVar43 + 0x28);
    if (piVar47 == (int *)0x0) {
      if (*(char *)(lVar44 + 99) == '\0') {
        if (*(char *)(lVar44 + 100) == '\0') {
          *(undefined1 *)(lVar44 + 99) = 1;
          if (0 < *(int *)(lVar44 + 0xdc)) {
            *(undefined4 *)(lVar44 + 400) = 1;
          }
          uVar7 = 7;
          *(undefined2 *)(lVar44 + 0x19c) = 0;
          *(int *)(lVar44 + 0x198) = *(int *)(lVar44 + 0x198) + 1;
          if (*(long *)(lVar44 + 0x158) != 0) {
            *(undefined4 *)(*(long *)(lVar44 + 0x158) + 0x18) = 7;
          }
        }
        else {
          uVar7 = 7;
        }
      }
      else {
        uVar7 = 7;
      }
    }
    else {
      *(short *)((long)piVar47 + 6) = (short)iVar16;
      *(short *)(piVar47 + 2) = (short)iVar8;
      *(int **)(piVar47 + 6) = piVar47 + (long)iVar8 * 2 + 8;
      uVar45 = *(undefined1 *)(lVar44 + 0x60);
      *(long *)(piVar47 + 4) = lVar44;
      *(undefined1 *)(piVar47 + 1) = uVar45;
      *piVar47 = 1;
      fastMemset((____u8)(piVar47 + 10),0,uVar43);
      if (0 < iVar16) {
        uVar40 = 0;
        do {
          lVar39 = multiSelectCollSeq(param_1,param_2,uVar40 & 0xffffffff);
          *(long *)(piVar47 + uVar40 * 2 + 8) = lVar39;
          if (lVar39 == 0) {
            *(undefined8 *)(piVar47 + uVar40 * 2 + 8) = *(undefined8 *)(lVar44 + 0x10);
          }
          uVar40 = uVar40 + 1;
        } while (iVar16 != (int)uVar40);
      }
      do {
        if (-1 < (int)*(uint *)(param_2 + 0x14)) {
          lVar39 = *plVar42;
          if (*(char *)(lVar39 + 99) == '\0') {
            lVar39 = plVar42[0x12] + (ulong)*(uint *)(param_2 + 0x14) * 0x18;
            *(int *)(lVar39 + 8) = iVar16;
            *piVar47 = *piVar47 + 1;
            if (*(char *)(lVar39 + 1) == '\0') {
              *(int **)(lVar39 + 0x10) = piVar47;
              *(undefined1 *)(lVar39 + 1) = 0xf7;
            }
            else {
              vdbeChangeP4Full(plVar42,lVar39,piVar47,0xfffffff7);
            }
          }
          else {
            iVar8 = *piVar47;
            DAT_0111a8a0 = iVar16;
            *piVar47 = iVar8 + 1;
            if ((*(long *)(lVar39 + 0x2f8) == 0) && (*piVar47 = iVar8, iVar8 == 0)) {
              lVar39 = *(long *)(piVar47 + 4);
              if (lVar39 == 0) {
LAB_010b9428:
                if (sqlite3Config != 0) {
                  iVar8 = (*DAT_01118580)(piVar47);
                  sqlite3Stat = sqlite3Stat - iVar8;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(piVar47);
              }
              else if (*(long *)(lVar39 + 0x2f8) == 0) {
                if (*(int **)(lVar39 + 0x1e8) <= piVar47) goto LAB_010b9428;
                if (piVar47 < *(int **)(lVar39 + 0x1d8)) {
                  if (piVar47 < *(int **)(lVar39 + 0x1e0)) goto LAB_010b9428;
                  *(undefined8 *)piVar47 = *(undefined8 *)(lVar39 + 0x1c0);
                  *(int **)(lVar39 + 0x1c0) = piVar47;
                }
                else {
                  *(undefined8 *)piVar47 = *(undefined8 *)(lVar39 + 0x1d0);
                  *(int **)(lVar39 + 0x1d0) = piVar47;
                }
              }
              else {
                measureAllocationSize(lVar39,piVar47);
              }
            }
          }
          param_2[0x14] = 0xff;
          param_2[0x15] = 0xff;
          param_2[0x16] = 0xff;
          param_2[0x17] = 0xff;
          if (-1 < (int)*(uint *)(param_2 + 0x18)) {
            lVar39 = *plVar42;
            if (*(char *)(lVar39 + 99) == '\0') {
              lVar39 = plVar42[0x12] + (ulong)*(uint *)(param_2 + 0x18) * 0x18;
              *(int *)(lVar39 + 8) = iVar16;
              *piVar47 = *piVar47 + 1;
              if (*(char *)(lVar39 + 1) == '\0') {
                *(int **)(lVar39 + 0x10) = piVar47;
                *(undefined1 *)(lVar39 + 1) = 0xf7;
              }
              else {
                vdbeChangeP4Full(plVar42,lVar39,piVar47,0xfffffff7);
              }
            }
            else {
              iVar8 = *piVar47;
              DAT_0111a8a0 = iVar16;
              *piVar47 = iVar8 + 1;
              if ((*(long *)(lVar39 + 0x2f8) == 0) && (*piVar47 = iVar8, iVar8 == 0)) {
                lVar39 = *(long *)(piVar47 + 4);
                if (lVar39 == 0) {
LAB_010b94f0:
                  if (sqlite3Config != 0) {
                    iVar8 = (*DAT_01118580)(piVar47);
                    sqlite3Stat = sqlite3Stat - iVar8;
                    DAT_0111a540 = DAT_0111a540 + -1;
                  }
                  (*DAT_01118570)(piVar47);
                }
                else if (*(long *)(lVar39 + 0x2f8) == 0) {
                  if (*(int **)(lVar39 + 0x1e8) <= piVar47) goto LAB_010b94f0;
                  if (piVar47 < *(int **)(lVar39 + 0x1d8)) {
                    if (piVar47 < *(int **)(lVar39 + 0x1e0)) goto LAB_010b94f0;
                    *(undefined8 *)piVar47 = *(undefined8 *)(lVar39 + 0x1c0);
                    *(int **)(lVar39 + 0x1c0) = piVar47;
                  }
                  else {
                    *(undefined8 *)piVar47 = *(undefined8 *)(lVar39 + 0x1d0);
                    *(int **)(lVar39 + 0x1d0) = piVar47;
                  }
                }
                else {
                  measureAllocationSize(lVar39,piVar47);
                }
              }
            }
            param_2[0x18] = 0xff;
            param_2[0x19] = 0xff;
            param_2[0x1a] = 0xff;
            param_2[0x1b] = 0xff;
          }
        }
        param_2 = *(byte **)(param_2 + 0x50);
      } while (param_2 != (byte *)0x0);
      iVar8 = *piVar47;
      *piVar47 = iVar8 + -1;
      if (iVar8 + -1 == 0) {
        lVar39 = *(long *)(piVar47 + 4);
        if (lVar39 != 0) {
          if (*(long *)(lVar39 + 0x2f8) != 0) {
            measureAllocationSize(lVar39,piVar47);
            goto LAB_010b9754;
          }
          if (piVar47 < *(int **)(lVar39 + 0x1e8)) {
            if (*(int **)(lVar39 + 0x1d8) <= piVar47) {
              *(undefined8 *)piVar47 = *(undefined8 *)(lVar39 + 0x1d0);
              *(int **)(lVar39 + 0x1d0) = piVar47;
              goto LAB_010b9754;
            }
            if (*(int **)(lVar39 + 0x1e0) <= piVar47) {
              *(undefined8 *)piVar47 = *(undefined8 *)(lVar39 + 0x1c0);
              *(int **)(lVar39 + 0x1c0) = piVar47;
              goto LAB_010b9754;
            }
          }
        }
        if (sqlite3Config != 0) {
          iVar8 = (*DAT_01118580)(piVar47);
          sqlite3Stat = sqlite3Stat - iVar8;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(piVar47);
      }
    }
  }
LAB_010b9754:
  *(ulong *)((long)param_3 + 0xc) = CONCAT44(uStack_e0,uStack_e4);
  if (lVar46 != 0) {
    if (*param_1 == 0) {
      plVar42 = (long *)sqlite3Malloc(0x18);
    }
    else {
      plVar42 = (long *)sqlite3DbMallocRawNN(*param_1,0x18);
    }
    if (plVar42 == (long *)0x0) {
      clearSelect(*param_1,lVar46,1);
    }
    else {
      *plVar42 = param_1[0x30];
      param_1[0x30] = (long)plVar42;
      plVar42[1] = lVar46;
      plVar42[2] = (long)sqlite3SelectDelete;
    }
  }
  return uVar7;
}

