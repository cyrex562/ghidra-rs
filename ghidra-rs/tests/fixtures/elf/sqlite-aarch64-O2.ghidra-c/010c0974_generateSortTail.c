
void generateSortTail(long param_1,long param_2,undefined8 *param_3,uint param_4,byte *param_5)

{
  bool bVar1;
  byte bVar2;
  short *psVar3;
  short *psVar4;
  undefined2 *puVar5;
  undefined2 *puVar6;
  undefined2 *puVar7;
  undefined2 *puVar8;
  undefined2 *puVar9;
  undefined2 *puVar10;
  int iVar11;
  uint uVar12;
  int iVar13;
  undefined4 uVar14;
  byte bVar15;
  char cVar16;
  short sVar17;
  undefined4 uVar18;
  undefined6 uVar19;
  undefined2 uVar20;
  undefined4 uVar21;
  undefined6 uVar22;
  undefined4 uVar23;
  undefined6 uVar24;
  int iVar25;
  int iVar26;
  long lVar27;
  undefined8 uVar28;
  long lVar29;
  undefined1 *puVar30;
  ulong uVar31;
  uint uVar32;
  undefined4 *puVar33;
  undefined8 *puVar34;
  short *psVar35;
  undefined4 uVar36;
  undefined2 *puVar37;
  ulong uVar38;
  undefined2 *puVar39;
  short *psVar40;
  short *psVar41;
  long *plVar42;
  int *piVar43;
  ulong uVar44;
  int iVar45;
  int iVar46;
  ushort *puVar47;
  int iVar48;
  int iVar49;
  int iVar50;
  int iVar51;
  int iVar52;
  int iVar53;
  int iVar54;
  int iVar55;
  int iVar56;
  int iVar57;
  int iVar58;
  int iVar59;
  int iVar60;
  int iVar61;
  int local_90;
  int local_84;
  int local_6c;
  uint local_64;
  
  uVar36 = *(undefined4 *)(param_5 + 4);
  iVar11 = *(int *)(param_1 + 0x44);
  uVar12 = *(uint *)((long)param_3 + 0x1c);
  plVar42 = *(long **)(param_1 + 0x10);
  lVar29 = *(long *)(param_2 + 0x20);
  piVar43 = (int *)*param_3;
  iVar13 = *(int *)((long)param_3 + 0x14);
  bVar15 = *param_5;
  *(int *)(param_1 + 0x44) = iVar11 + -1;
  if (iVar13 != 0) {
    iVar25 = (int)plVar42[0x13];
    uVar14 = *(undefined4 *)(param_3 + 2);
    if (iVar25 < *(int *)((long)plVar42 + 0x9c)) {
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar25 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar25 + 1;
      *puVar33 = 0xc;
      puVar33[1] = uVar14;
      puVar33[2] = iVar13;
      puVar33[3] = 0;
      *(undefined8 *)(puVar33 + 4) = 0;
    }
    else {
      growOp3(plVar42,0xc,uVar14,iVar13,0);
    }
    iVar13 = (int)plVar42[0x13];
    if (iVar13 < *(int *)((long)plVar42 + 0x9c)) {
      puVar34 = (undefined8 *)(plVar42[0x12] + (long)iVar13 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar13 + 1;
      *puVar34 = 0xb;
      *(uint *)(puVar34 + 1) = uVar12;
      *(undefined4 *)((long)puVar34 + 0xc) = 0;
      puVar34[2] = 0;
    }
    else {
      growOp3(plVar42,0xb,0,uVar12,0);
    }
    lVar27 = plVar42[3];
    if (*(int *)(lVar27 + 0x44) + *(int *)(lVar27 + 0x48) < 0) {
      resizeResolveLabel(lVar27,plVar42);
    }
    else {
      *(int *)(*(long *)(lVar27 + 0x50) + (long)(int)~*(uint *)((long)param_3 + 0x14) * 4) =
           (int)plVar42[0x13];
    }
  }
  uVar32 = (uint)bVar15;
  iVar13 = *(int *)((long)param_3 + 0xc);
  local_64 = param_4;
  if ((uVar32 < 0xe) && ((1 << (ulong)(uVar32 & 0x1f) & 0x2600U) != 0)) {
    local_6c = *(int *)(param_5 + 0xc);
    local_84 = 0;
  }
  else {
    cVar16 = *(char *)(param_1 + 0x1f);
    if (cVar16 == '\0') {
      local_84 = *(int *)(param_1 + 0x38) + 1;
      *(int *)(param_1 + 0x38) = local_84;
      if ((uVar32 & 0xfffffffd) == 0xc) {
LAB_010c1364:
        local_64 = 0;
        local_6c = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = local_6c;
      }
      else {
        if (param_4 != 1) goto LAB_010c1748;
LAB_010c1510:
        local_6c = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = local_6c;
LAB_010c1520:
        local_64 = 1;
      }
    }
    else {
      *(byte *)(param_1 + 0x1f) = cVar16 - 1U;
      local_84 = *(int *)(param_1 + (ulong)(byte)(cVar16 - 1U) * 4 + 200);
      if ((uVar32 & 0xfffffffd) == 0xc) {
        if (cVar16 == '\x01') goto LAB_010c1364;
        local_64 = 0;
        *(byte *)(param_1 + 0x1f) = cVar16 - 2U;
        local_6c = *(int *)(param_1 + (ulong)(byte)(cVar16 - 2U) * 4 + 200);
      }
      else {
        if (param_4 == 1) {
          if (cVar16 == '\x01') goto LAB_010c1510;
          *(byte *)(param_1 + 0x1f) = cVar16 - 2U;
          local_6c = *(int *)(param_1 + (ulong)(byte)(cVar16 - 2U) * 4 + 200);
          goto LAB_010c1520;
        }
LAB_010c1748:
        if (*(int *)(param_1 + 0x28) < (int)param_4) {
          local_6c = *(int *)(param_1 + 0x38) + 1;
          *(uint *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + param_4;
        }
        else {
          local_6c = *(int *)(param_1 + 0x2c);
          *(uint *)(param_1 + 0x28) = *(int *)(param_1 + 0x28) - param_4;
          *(uint *)(param_1 + 0x2c) = local_6c + param_4;
        }
      }
    }
  }
  iVar25 = *piVar43;
  iVar48 = *(int *)(param_3 + 1);
  if ((*(byte *)((long)param_3 + 0x24) & 1) == 0) {
    local_90 = (int)plVar42[0x13];
    if (local_90 < *(int *)((long)plVar42 + 0x9c)) {
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)local_90 * 0x18);
      *(int *)(plVar42 + 0x13) = local_90 + 1;
      *puVar33 = 0x25;
      puVar33[1] = iVar13;
      puVar33[2] = uVar12;
      puVar33[3] = 0;
      *(undefined8 *)(puVar33 + 4) = 0;
    }
    else {
      local_90 = growOp3(plVar42,0x25,iVar13,uVar12,0);
    }
    iVar26 = *(int *)(param_2 + 0xc);
    iVar45 = iVar13;
    if (iVar26 < 1) {
      iVar46 = 1;
    }
    else {
      iVar49 = (int)plVar42[0x13];
      if (iVar49 < *(int *)((long)plVar42 + 0x9c)) {
        iVar46 = 1;
        puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar49 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar49 + 1;
        *puVar33 = 0x31;
        puVar33[1] = iVar26;
        puVar33[2] = iVar11 + -1;
        puVar33[3] = 1;
        goto LAB_010c0e28;
      }
      iVar46 = 1;
      growOp3(plVar42,0x31,iVar26,iVar11 + -1,1);
    }
  }
  else {
    iVar45 = *(int *)(param_1 + 0x34);
    iVar49 = *(int *)((long)param_3 + 0x14);
    iVar26 = *(int *)(param_1 + 0x38) + 1;
    *(int *)(param_1 + 0x34) = iVar45 + 1;
    *(int *)(param_1 + 0x38) = iVar26;
    if (iVar49 == 0) {
      iVar49 = 0;
    }
    else {
      iVar49 = (int)plVar42[0x13];
      if (iVar49 < *(int *)((long)plVar42 + 0x9c)) {
        puVar30 = (undefined1 *)(plVar42[0x12] + (long)iVar49 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar49 + 1;
        *puVar30 = 0x11;
        *(undefined8 *)(puVar30 + 9) = 0;
        *(undefined8 *)(puVar30 + 1) = 0;
        *(undefined8 *)(puVar30 + 0x10) = 0;
      }
      else {
        iVar49 = growOp3(plVar42,0x11,0,0,0);
      }
    }
    iVar46 = (int)plVar42[0x13];
    if (iVar46 < *(int *)((long)plVar42 + 0x9c)) {
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar46 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar46 + 1;
      *puVar33 = 0x77;
      puVar33[1] = iVar45;
      puVar33[2] = iVar26;
      puVar33[3] = local_64 + (iVar25 - iVar48) + 1;
      *(undefined8 *)(puVar33 + 4) = 0;
      local_90 = (int)plVar42[0x13];
    }
    else {
      growOp3(plVar42,0x77,iVar45,iVar26);
      local_90 = (int)plVar42[0x13];
    }
    if (iVar49 != 0) {
      if (*(char *)(*plVar42 + 99) == '\0') {
        iVar46 = local_90 + -1;
        if (-1 < iVar49) {
          iVar46 = iVar49;
        }
        puVar30 = (undefined1 *)(plVar42[0x12] + (long)iVar46 * 0x18);
      }
      else {
        puVar30 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar30 + 8) = local_90;
    }
    if (local_90 < *(int *)((long)plVar42 + 0x9c)) {
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)local_90 * 0x18);
      *(int *)(plVar42 + 0x13) = local_90 + 1;
      *puVar33 = 0x24;
      puVar33[1] = iVar13;
      puVar33[2] = uVar12;
      puVar33[3] = 0;
      *(undefined8 *)(puVar33 + 4) = 0;
    }
    else {
      local_90 = growOp3(plVar42,0x24,iVar13,uVar12,0);
    }
    iVar49 = *(int *)(param_2 + 0xc);
    if (0 < iVar49) {
      iVar46 = (int)plVar42[0x13];
      if (iVar46 < *(int *)((long)plVar42 + 0x9c)) {
        puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar46 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar46 + 1;
        *puVar33 = 0x31;
        puVar33[1] = iVar49;
        puVar33[2] = iVar11 + -1;
        puVar33[3] = 1;
        *(undefined8 *)(puVar33 + 4) = 0;
      }
      else {
        growOp3(plVar42,0x31,iVar49,iVar11 + -1,1);
      }
    }
    iVar49 = (int)plVar42[0x13];
    if (iVar49 < *(int *)((long)plVar42 + 0x9c)) {
      iVar46 = 0;
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar49 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar49 + 1;
      *puVar33 = 0x83;
      puVar33[1] = iVar13;
      puVar33[2] = iVar26;
      puVar33[3] = iVar45;
LAB_010c0e28:
      *(undefined8 *)(puVar33 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x83,iVar13,iVar26,iVar45);
      iVar46 = 0;
    }
  }
  iVar46 = iVar46 + (iVar25 - iVar48);
  if (0 < (int)local_64) {
    iVar25 = iVar46 + -1;
    uVar44 = (ulong)local_64;
    if (local_64 < 4) {
      uVar31 = 0;
LAB_010c1004:
      lVar27 = uVar44 - uVar31;
      psVar35 = (short *)(lVar29 + uVar31 * 0x18 + 0x1c);
      do {
        if (*psVar35 == 0) {
          iVar25 = iVar25 + 1;
        }
        lVar27 = lVar27 + -1;
        psVar35 = psVar35 + 0xc;
      } while (lVar27 != 0);
    }
    else if (local_64 < 0x10) {
      uVar38 = 0;
LAB_010c0f9c:
      iVar26 = 0;
      iVar49 = 0;
      uVar31 = uVar44 & 0x7ffffffc;
      lVar27 = uVar38 - uVar31;
      iVar48 = 0;
      psVar35 = (short *)(lVar29 + uVar38 * 0x18 + 0x34);
      do {
        psVar3 = psVar35 + -0xc;
        psVar4 = psVar35 + 0xc;
        lVar27 = lVar27 + 4;
        sVar17 = *psVar35;
        psVar40 = psVar35 + 0x18;
        psVar35 = psVar35 + 0x30;
        uVar38 = (ulong)CONCAT51((int5)(((uint6)(byte)-(*psVar40 == 0) << 0x20) >> 8),
                                 -(*psVar4 == 0)) & 0xffffffffffffff01;
        uVar38 = (ulong)CONCAT14((char)(uVar38 >> 0x20),(uint)(byte)uVar38) & 0xffffff01ffffffff;
        iVar25 = iVar25 + (uint)(-(*psVar3 == 0) & 1);
        iVar48 = iVar48 + (uint)(-(sVar17 == 0) & 1);
        iVar26 = iVar26 + (int)uVar38;
        iVar49 = iVar49 + (uint)(byte)(uVar38 >> 0x20);
      } while (lVar27 != 0);
      iVar25 = iVar25 + iVar48 + iVar26 + iVar49;
      if (uVar31 != uVar44) goto LAB_010c1004;
    }
    else {
      iVar26 = 0;
      iVar49 = 0;
      iVar50 = 0;
      iVar51 = 0;
      iVar52 = 0;
      iVar53 = 0;
      iVar54 = 0;
      iVar55 = 0;
      iVar56 = 0;
      iVar57 = 0;
      uVar31 = uVar44 & 0x7ffffff0;
      iVar58 = 0;
      iVar59 = 0;
      iVar60 = 0;
      iVar61 = 0;
      puVar37 = (undefined2 *)(lVar29 + 0xc4);
      uVar38 = uVar44 & 0x7ffffff0;
      iVar48 = 0;
      do {
        psVar3 = puVar37 + -0x54;
        psVar41 = puVar37 + -0x24;
        uVar38 = uVar38 - 0x10;
        puVar39 = puVar37 + -0x3c;
        psVar40 = puVar37 + -0x30;
        puVar5 = puVar37 + 0x18;
        uVar20 = *puVar37;
        psVar35 = puVar37 + 0xc;
        puVar6 = puVar37 + 0x24;
        uVar18 = CONCAT13((char)((ushort)puVar37[-0x18] >> 8),
                          CONCAT12((char)puVar37[-0x18],*psVar41));
        uVar19 = CONCAT15((char)((ushort)puVar37[-0xc] >> 8),CONCAT14((char)puVar37[-0xc],uVar18));
        uVar14 = CONCAT13((char)((ushort)puVar37[-0x48] >> 8),CONCAT12((char)puVar37[-0x48],*psVar3)
                         );
        puVar7 = puVar37 + 0x30;
        psVar4 = puVar37 + 0x3c;
        puVar8 = puVar37 + 0x48;
        puVar9 = puVar37 + 0x54;
        puVar10 = puVar37 + 0x60;
        puVar37 = puVar37 + 0xc0;
        uVar23 = CONCAT13((char)((ushort)*puVar8 >> 8),CONCAT12((char)*puVar8,*psVar4));
        uVar24 = CONCAT15((char)((ushort)*puVar9 >> 8),CONCAT14((char)*puVar9,uVar23));
        uVar21 = CONCAT13((char)((ushort)*puVar5 >> 8),CONCAT12((char)*puVar5,*psVar35));
        uVar22 = CONCAT15((char)((ushort)*puVar6 >> 8),CONCAT14((char)*puVar6,uVar21));
        iVar54 = iVar54 + (uint)(-(*psVar41 == 0) & 1);
        iVar55 = iVar55 + (uint)(-((short)((uint)uVar18 >> 0x10) == 0) & 1);
        iVar56 = iVar56 + (uint)(-((short)((uint6)uVar19 >> 0x20) == 0) & 1);
        iVar57 = iVar57 + (uint)(-((short)(CONCAT17((char)((ushort)uVar20 >> 8),
                                                    CONCAT16((char)uVar20,uVar19)) >> 0x30) == 0) &
                                1);
        iVar25 = iVar25 + (uint)(-(*psVar3 == 0) & 1);
        iVar48 = iVar48 + (uint)(-((short)((uint)uVar14 >> 0x10) == 0) & 1);
        iVar26 = iVar26 + (uint)(-((short)(CONCAT15((char)((ushort)*puVar39 >> 8),
                                                    CONCAT14((char)*puVar39,uVar14)) >> 0x20) == 0)
                                & 1);
        iVar49 = iVar49 + (uint)(-(*psVar40 == 0) & 1);
        iVar58 = iVar58 + (uint)(-(*psVar4 == 0) & 1);
        iVar59 = iVar59 + (uint)(-((short)((uint)uVar23 >> 0x10) == 0) & 1);
        iVar60 = iVar60 + (uint)(-((short)((uint6)uVar24 >> 0x20) == 0) & 1);
        iVar61 = iVar61 + (uint)(-((short)(CONCAT17((char)((ushort)*puVar10 >> 8),
                                                    CONCAT16((char)*puVar10,uVar24)) >> 0x30) == 0)
                                & 1);
        iVar50 = iVar50 + (uint)(-(*psVar35 == 0) & 1);
        iVar51 = iVar51 + (uint)(-((short)((uint)uVar21 >> 0x10) == 0) & 1);
        iVar52 = iVar52 + (uint)(-((short)((uint6)uVar22 >> 0x20) == 0) & 1);
        iVar53 = iVar53 + (uint)(-((short)(CONCAT17((char)((ushort)*puVar7 >> 8),
                                                    CONCAT16((char)*puVar7,uVar22)) >> 0x30) == 0) &
                                1);
      } while (uVar38 != 0);
      iVar25 = iVar50 + iVar25 + iVar58 + iVar54 + iVar51 + iVar48 + iVar59 + iVar55 +
               iVar52 + iVar26 + iVar60 + iVar56 + iVar53 + iVar49 + iVar61 + iVar57;
      if (uVar31 != uVar44) {
        uVar38 = uVar31;
        if ((local_64 & 0xc) == 0) goto LAB_010c1004;
        goto LAB_010c0f9c;
      }
    }
    puVar47 = (ushort *)(lVar29 + (ulong)local_64 * 0x18 + 4);
    do {
      iVar26 = (int)plVar42[0x13];
      uVar32 = (uint)*puVar47;
      iVar48 = iVar25;
      if (uVar32 != 0) {
        iVar48 = uVar32 - 1;
      }
      if (iVar26 < *(int *)((long)plVar42 + 0x9c)) {
        puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar26 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar26 + 1;
        *puVar33 = 0x5c;
        puVar33[1] = iVar45;
        puVar33[2] = iVar48;
        puVar33[3] = local_6c + -1 + (int)uVar44;
        *(undefined8 *)(puVar33 + 4) = 0;
      }
      else {
        growOp3(plVar42,0x5c,iVar45,iVar48,local_6c + -1 + (int)uVar44);
      }
      iVar25 = iVar25 - (uint)(uVar32 == 0);
      bVar1 = 1 < uVar44;
      uVar44 = uVar44 - 1;
      puVar47 = puVar47 + -0xc;
    } while (bVar1);
  }
  if (bVar15 < 0xc) {
    if (bVar15 == 9) {
      iVar25 = (int)plVar42[0x13];
      uVar36 = *(undefined4 *)(param_5 + 0xc);
      if (iVar25 < *(int *)((long)plVar42 + 0x9c)) {
        puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar25 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar25 + 1;
        *puVar33 = 0x52;
        puVar33[1] = uVar36;
        puVar33[2] = local_64;
        puVar33[3] = 0;
        *(undefined8 *)(puVar33 + 4) = 0;
      }
      else {
        uVar28 = 0x52;
        uVar32 = local_64;
LAB_010c13c4:
        growOp3(plVar42,uVar28,uVar36,uVar32,0);
      }
    }
    else if (bVar15 != 10) {
      if (bVar15 == 0xb) {
        sqlite3VdbeAddOp4(plVar42,0x5f,local_6c,local_64,local_84,*(undefined8 *)(param_5 + 0x18),
                          local_64);
        iVar25 = (int)plVar42[0x13];
        if (iVar25 < *(int *)((long)plVar42 + 0x9c)) {
          puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar25 * 0x18);
          *(int *)(plVar42 + 0x13) = iVar25 + 1;
          *puVar33 = 0x88;
          puVar33[1] = uVar36;
          puVar33[2] = local_84;
          puVar33[3] = local_6c;
          *(undefined8 *)(puVar33 + 4) = 0;
        }
        else {
          iVar25 = growOp3(plVar42,0x88,uVar36,local_84,local_6c);
        }
        if (*(char *)(*plVar42 + 99) == '\0') {
          lVar29 = plVar42[0x12] + (long)iVar25 * 0x18;
          *(undefined1 *)(lVar29 + 1) = 0xfd;
          *(uint *)(lVar29 + 0x10) = local_64;
        }
      }
      else {
LAB_010c11fc:
        iVar25 = (int)plVar42[0x13];
        uVar36 = *(undefined4 *)(param_5 + 4);
        if (*(int *)((long)plVar42 + 0x9c) <= iVar25) {
          uVar28 = 0xe;
          uVar32 = 0;
          goto LAB_010c13c4;
        }
        puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar25 * 0x18);
        *(int *)(plVar42 + 0x13) = iVar25 + 1;
        *puVar33 = 0xe;
        puVar33[1] = uVar36;
        *(undefined8 *)(puVar33 + 2) = 0;
        *(undefined8 *)(puVar33 + 4) = 0;
      }
    }
  }
  else {
    if (bVar15 != 0xc) {
      if (bVar15 == 0xf) {
        iVar25 = *(int *)(param_5 + 8);
        if (*(char *)(param_1 + 0x1f) == '\0') {
          iVar48 = *(int *)(param_1 + 0x38) + 1;
          *(int *)(param_1 + 0x38) = iVar48;
        }
        else {
          bVar2 = *(char *)(param_1 + 0x1f) - 1;
          *(byte *)(param_1 + 0x1f) = bVar2;
          iVar48 = *(int *)(param_1 + (ulong)bVar2 * 4 + 200);
        }
        iVar45 = (int)plVar42[0x13];
        iVar49 = local_64 + (iVar25 >> 0x1f);
        iVar26 = local_6c - (iVar25 >> 0x1f);
        if (iVar45 < *(int *)((long)plVar42 + 0x9c)) {
          puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar45 * 0x18);
          *(int *)(plVar42 + 0x13) = iVar45 + 1;
          *puVar33 = 0x5f;
          puVar33[1] = iVar26;
          puVar33[2] = iVar49;
          puVar33[3] = iVar48;
          *(undefined8 *)(puVar33 + 4) = 0;
        }
        else {
          growOp3(plVar42,0x5f,iVar26,iVar49,iVar48);
        }
        iVar26 = (int)plVar42[0x13];
        if (iVar25 < 0) {
          if (iVar26 < *(int *)((long)plVar42 + 0x9c)) {
            puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar26 * 0x18);
            *(int *)(plVar42 + 0x13) = iVar26 + 1;
            puVar33[2] = iVar48;
            *puVar33 = 0x7e;
            puVar33[1] = uVar36;
            puVar33[3] = local_6c;
            *(undefined8 *)(puVar33 + 4) = 0;
          }
          else {
            growOp3(plVar42,0x7e,uVar36,iVar48,local_6c);
          }
        }
        else {
          if (iVar26 < *(int *)((long)plVar42 + 0x9c)) {
            puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar26 * 0x18);
            *(int *)(plVar42 + 0x13) = iVar26 + 1;
            puVar33[2] = iVar48;
            *puVar33 = 0x88;
            puVar33[1] = uVar36;
            puVar33[3] = local_6c;
            *(undefined8 *)(puVar33 + 4) = 0;
          }
          else {
            iVar26 = growOp3(plVar42,0x88,uVar36,iVar48,local_6c);
          }
          if (*(char *)(*plVar42 + 99) == '\0') {
            lVar29 = plVar42[0x12] + (long)iVar26 * 0x18;
            *(undefined1 *)(lVar29 + 1) = 0xfd;
            *(int *)(lVar29 + 0x10) = iVar25;
          }
        }
        goto LAB_010c1570;
      }
      if (bVar15 != 0xe) goto LAB_010c11fc;
    }
    iVar25 = (int)plVar42[0x13];
    if (iVar25 < *(int *)((long)plVar42 + 0x9c)) {
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar25 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar25 + 1;
      *puVar33 = 0x5c;
      puVar33[1] = iVar45;
      puVar33[2] = iVar46;
      puVar33[3] = local_6c;
      *(undefined8 *)(puVar33 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x5c,iVar45,iVar46,local_6c);
    }
    iVar25 = (int)plVar42[0x13];
    if (iVar25 < *(int *)((long)plVar42 + 0x9c)) {
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar25 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar25 + 1;
      *puVar33 = 0x7d;
      puVar33[1] = uVar36;
      puVar33[2] = local_84;
      puVar33[3] = 0;
      *(undefined8 *)(puVar33 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x7d,uVar36,local_84,0);
    }
    iVar25 = (int)plVar42[0x13];
    if (iVar25 < *(int *)((long)plVar42 + 0x9c)) {
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar25 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar25 + 1;
      *puVar33 = 0x7e;
      puVar33[1] = uVar36;
      puVar33[2] = local_6c;
      puVar33[3] = local_84;
      *(undefined8 *)(puVar33 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x7e,uVar36,local_6c,local_84);
    }
    if (0 < (int)*(uint *)(plVar42 + 0x13)) {
      *(undefined2 *)(plVar42[0x12] + (ulong)*(uint *)(plVar42 + 0x13) * 0x18 + -0x16) = 8;
    }
  }
LAB_010c1570:
  if (local_84 != 0) {
    if ((bVar15 == 0xb) && (local_64 != 1)) {
      if (*(int *)(param_1 + 0x28) < (int)local_64) {
        *(uint *)(param_1 + 0x28) = local_64;
        *(int *)(param_1 + 0x2c) = local_6c;
      }
    }
    else if (local_6c != 0) {
      bVar15 = *(byte *)(param_1 + 0x1f);
      if (bVar15 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar15 + 1;
        *(int *)(param_1 + (ulong)bVar15 * 4 + 200) = local_6c;
      }
    }
    bVar15 = *(byte *)(param_1 + 0x1f);
    if (bVar15 < 8) {
      *(byte *)(param_1 + 0x1f) = bVar15 + 1;
      *(int *)(param_1 + (ulong)bVar15 * 4 + 200) = local_84;
    }
  }
  lVar29 = plVar42[3];
  if (*(int *)(lVar29 + 0x44) + *(int *)(lVar29 + 0x48) < 0) {
    resizeResolveLabel(lVar29,plVar42);
  }
  else {
    *(int *)(*(long *)(lVar29 + 0x50) + (long)-iVar11 * 4) = (int)plVar42[0x13];
  }
  iVar11 = (int)plVar42[0x13];
  if ((*(byte *)((long)param_3 + 0x24) & 1) == 0) {
    if (*(int *)((long)plVar42 + 0x9c) <= iVar11) {
      uVar28 = 5;
LAB_010c1680:
      growOp3(plVar42,uVar28,iVar13,local_90 + 1,0);
      iVar11 = *(int *)(param_3 + 2);
      goto joined_r0x010c1694;
    }
    puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar11 * 0x18);
    uVar36 = 5;
  }
  else {
    if (*(int *)((long)plVar42 + 0x9c) <= iVar11) {
      uVar28 = 3;
      goto LAB_010c1680;
    }
    puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar11 * 0x18);
    uVar36 = 3;
  }
  *(int *)(plVar42 + 0x13) = iVar11 + 1;
  *puVar33 = uVar36;
  puVar33[1] = iVar13;
  puVar33[2] = local_90 + 1;
  puVar33[3] = 0;
  *(undefined8 *)(puVar33 + 4) = 0;
  iVar11 = *(int *)(param_3 + 2);
joined_r0x010c1694:
  if (iVar11 != 0) {
    iVar13 = (int)plVar42[0x13];
    if (iVar13 < *(int *)((long)plVar42 + 0x9c)) {
      puVar33 = (undefined4 *)(plVar42[0x12] + (long)iVar13 * 0x18);
      *(int *)(plVar42 + 0x13) = iVar13 + 1;
      *puVar33 = 0x42;
      puVar33[1] = iVar11;
      *(undefined8 *)(puVar33 + 2) = 0;
      *(undefined8 *)(puVar33 + 4) = 0;
    }
    else {
      growOp3(plVar42,0x42,iVar11,0,0);
    }
  }
  lVar29 = plVar42[3];
  if (*(int *)(lVar29 + 0x44) + *(int *)(lVar29 + 0x48) < 0) {
    resizeResolveLabel(lVar29,plVar42);
    return;
  }
  *(int *)(*(long *)(lVar29 + 0x50) + (long)(int)~uVar12 * 4) = (int)plVar42[0x13];
  return;
}

