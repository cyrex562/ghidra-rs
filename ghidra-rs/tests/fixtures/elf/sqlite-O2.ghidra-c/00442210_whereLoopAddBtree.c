
void whereLoopAddBtree(long *param_1,ulong param_2)

{
  long lVar1;
  byte bVar2;
  ushort uVar3;
  undefined4 uVar4;
  ulong *puVar5;
  long lVar6;
  int *piVar7;
  ulong uVar8;
  byte bVar9;
  short sVar10;
  undefined2 uVar11;
  short sVar12;
  short sVar13;
  int iVar14;
  int iVar15;
  ulong uVar16;
  ulong uVar17;
  short *psVar18;
  int iVar19;
  char *pcVar20;
  ulong extraout_RDX;
  long lVar21;
  int *piVar22;
  byte bVar23;
  char *pcVar24;
  short *psVar25;
  short **ppsVar26;
  undefined8 *puVar27;
  long lVar28;
  short **ppsVar29;
  long *plVar30;
  bool bVar31;
  char *pcVar32;
  long in_FS_OFFSET;
  bool bVar33;
  undefined2 local_fa;
  short **local_f8;
  undefined4 local_f0;
  code *pcStack_e0;
  undefined1 local_d8 [16];
  short sStack_c4;
  short ***local_c0;
  short *local_b8 [3];
  long local_a0;
  undefined8 local_90;
  undefined2 local_5c;
  undefined4 local_5a;
  undefined1 local_56;
  byte local_55;
  short local_44;
  undefined2 local_42;
  long local_40;
  
  puVar5 = (ulong *)param_1[3];
  puVar27 = (undefined8 *)*param_1;
  lVar6 = param_1[1];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_fa = 0xffff;
  lVar1 = puVar27[1] + 8 + (ulong)(byte)puVar5[2] * 0x70;
  bVar2 = *(byte *)(lVar1 + 0x3d);
  lVar28 = *(long *)(lVar1 + 0x20);
  if ((bVar2 & 2) == 0) {
    if ((*(byte *)(lVar28 + 0x30) & 0x80) != 0) {
      ppsVar29 = *(short ***)(lVar28 + 0x10);
      lVar21 = param_1[4];
      goto joined_r0x004428a9;
    }
    ppsVar29 = local_b8;
    local_42 = 0;
    ppsVar26 = ppsVar29;
    for (lVar21 = 0xe; lVar21 != 0; lVar21 = lVar21 + -1) {
      *ppsVar26 = (short *)0x0;
      ppsVar26 = ppsVar26 + 1;
    }
    local_56 = 5;
    local_5a = 0x10001;
    bVar2 = *(byte *)(lVar1 + 0x3d);
    local_a0 = lVar28;
    local_55 = local_55 | 3;
    sVar10 = *(short *)(lVar28 + 0x3a);
    local_5c = *(undefined2 *)(lVar28 + 0x3c);
    local_44 = sVar10;
    local_b8[1] = &local_fa;
    local_b8[2] = &local_44;
    if ((bVar2 & 1) == 0) {
      local_90 = *(undefined8 *)(*(long *)(lVar1 + 0x20) + 0x10);
    }
    if ((param_1[4] != 0) || ((*(byte *)((long)puVar27 + 0x3c) & 0x20) != 0)) {
      psVar18 = (short *)0x0;
      goto LAB_0044229f;
    }
    if (((*(byte *)(*(long *)*puVar27 + 0x31) & 0x80) != 0) && ((bVar2 & 3) == 0)) {
      bVar31 = true;
      goto LAB_00442a4e;
    }
  }
  else {
    ppsVar29 = *(short ***)(lVar1 + 0x68);
    lVar21 = param_1[4];
joined_r0x004428a9:
    bVar31 = ppsVar29 != (short **)0x0;
    if ((((lVar21 == 0) && ((*(byte *)((long)puVar27 + 0x3c) & 0x20) == 0)) &&
        ((*(byte *)(*(long *)*puVar27 + 0x31) & 0x80) != 0)) && ((bVar2 & 3) == 0)) {
      sVar10 = *(short *)(lVar28 + 0x3a);
LAB_00442a4e:
      if (((*(byte *)(lVar28 + 0x30) & 0x80) == 0) && ((bVar2 & 0x28) == 0)) {
        sVar13 = 0;
        uVar17 = *(ulong *)(lVar6 + 0x20);
        uVar16 = (long)*(int *)(lVar6 + 0x14) * 0x38 + uVar17;
        if (10 < sVar10) {
          sVar13 = sqlite3LogEst((long)sVar10);
          sVar13 = sVar13 + -0x21;
        }
        if (uVar17 < uVar16) {
          do {
            uVar8 = *(ulong *)(uVar17 + 0x28);
            if ((uVar8 & puVar5[1]) == 0) {
              iVar14 = termCanDriveIndex_isra_0
                                 (uVar17,*(undefined8 *)(lVar1 + 0x20),*(undefined1 *)(lVar1 + 0x3c)
                                  ,*(undefined4 *)(lVar1 + 0x40),0);
              bVar33 = true;
              if (iVar14 != 0) {
                puVar5[4] = 0;
                *(undefined2 *)(puVar5 + 3) = 1;
                *(undefined4 *)((long)puVar5 + 0x2c) = 1;
                *(ulong *)puVar5[7] = uVar17;
                if ((*(char *)(lVar28 + 0x3f) == '\x02') || ((*(byte *)(lVar28 + 0x31) & 0x40) != 0)
                   ) {
                  sVar12 = sVar13 + sVar10 + -10;
                }
                else {
                  sVar12 = sVar13 + sVar10 + 0x1c;
                }
                if (sVar12 < 0) {
                  sVar12 = 0;
                }
                *(undefined2 *)((long)puVar5 + 0x16) = 0x2b;
                *(short *)((long)puVar5 + 0x12) = sVar12;
                uVar11 = sqlite3LogEstAdd((int)sVar13,0x2b);
                *(undefined4 *)(puVar5 + 5) = 0x4000;
                *(undefined2 *)((long)puVar5 + 0x14) = uVar11;
                *puVar5 = param_2 | uVar8;
                iVar14 = whereLoopInsert(param_1,puVar5);
                bVar33 = iVar14 == 0;
              }
            }
            else {
              bVar33 = true;
            }
            uVar17 = uVar17 + 0x38;
          } while ((uVar17 < uVar16) && (bVar33));
          bVar31 = (bool)(bVar31 & bVar33);
        }
      }
    }
    if (!bVar31) {
LAB_004424bc:
      if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return;
    }
  }
  psVar18 = ppsVar29[9];
LAB_0044229f:
  bVar2 = 1;
LAB_004422c0:
  if (((psVar18 == (short *)0x0) ||
      (iVar14 = whereUsablePartialIndex
                          (*(undefined4 *)(lVar1 + 0x40),*(byte *)(lVar1 + 0x3c) >> 5 & 1,lVar6),
      iVar14 != 0)) &&
     (bVar23 = *(byte *)((long)ppsVar29 + 100) & 1, (*(byte *)((long)ppsVar29 + 100) & 1) == 0)) {
    uVar3 = *ppsVar29[2];
    *(undefined1 *)((long)puVar5 + 0x11) = 0;
    *(undefined4 *)((long)puVar5 + 0x2c) = 0;
    *puVar5 = param_2;
    bVar9 = *(byte *)((long)ppsVar29 + 99);
    *(undefined4 *)(puVar5 + 3) = 0;
    *(undefined2 *)((long)puVar5 + 0x1c) = 0;
    *(undefined2 *)((long)puVar5 + 0x12) = 0;
    *(ushort *)((long)puVar5 + 0x16) = uVar3;
    puVar5[4] = (ulong)ppsVar29;
    if (((bVar9 & 4) != 0) || (piVar7 = *(int **)(*param_1 + 0x10), piVar7 == (int *)0x0))
    goto LAB_004423eb;
    if (0 < *piVar7) {
      iVar14 = *(int *)(lVar1 + 0x40);
      iVar19 = 0;
      piVar22 = piVar7 + 2;
LAB_00442380:
      for (pcVar32 = *(char **)piVar22; pcVar32 != (char *)0x0; pcVar32 = *(char **)(pcVar32 + 0x10)
          ) {
        while( true ) {
          if ((*(uint *)(pcVar32 + 4) & 0x41000) == 0) {
            if ((*pcVar32 != -0x5a) || (iVar14 != *(int *)(pcVar32 + 0x2c))) {
              if ((ppsVar29[10] == (short *)0x0) || (*(short *)((long)ppsVar29 + 0x5e) == 0))
              goto LAB_004423be;
              psVar18 = ppsVar29[10] + 4;
              lVar21 = 0;
              goto LAB_00442555;
            }
            if (*(short *)(pcVar32 + 0x30) < 0) goto LAB_004426d2;
            if (*(ushort *)((long)ppsVar29 + 0x5e) == 0) goto LAB_004423be;
            psVar25 = ppsVar29[1];
            psVar18 = psVar25 + (ulong)(*(ushort *)((long)ppsVar29 + 0x5e) - 1) + 1;
            goto LAB_004426cd;
          }
          if ((*(uint *)(pcVar32 + 4) & 0x40000) == 0) break;
          pcVar32 = *(char **)(*(long *)(pcVar32 + 0x20) + 8);
          if (pcVar32 == (char *)0x0) goto LAB_004423be;
        }
      }
      goto LAB_004423be;
    }
    if ((~bVar9 & 3) == 0) goto LAB_00442701;
    if (((bVar9 & 0x20) == 0) &&
       (uVar17 = (ulong)ppsVar29[0xd] & *(ulong *)(lVar1 + 0x58), uVar17 != 0)) goto LAB_004428f9;
    goto LAB_0044240a;
  }
  iVar14 = 0;
  if ((*(byte *)(lVar1 + 0x3d) & 2) == 0) goto LAB_0044265c;
  goto LAB_004424bc;
  while (psVar25 = psVar25 + 1, psVar25 != psVar18) {
LAB_004426cd:
    if (*(short *)(pcVar32 + 0x30) == *psVar25) goto LAB_004426d2;
  }
LAB_004423be:
  iVar19 = iVar19 + 1;
  piVar22 = piVar22 + 6;
  if (*piVar7 <= iVar19) goto LAB_004423c9;
  goto LAB_00442380;
LAB_004426d2:
  bVar9 = *(byte *)((long)ppsVar29 + 99);
joined_r0x004426f6:
  bVar23 = bVar2;
  if ((~bVar9 & 3) == 0) goto LAB_00442701;
  if ((bVar9 & 0x20) == 0) {
    uVar17 = (ulong)ppsVar29[0xd] & *(ulong *)(lVar1 + 0x58);
    iVar14 = (-(uint)(uVar17 == 0) & 0x40) + 0x200;
  }
  else {
    iVar14 = 0x240;
    uVar17 = 0;
  }
  *(int *)(puVar5 + 5) = iVar14;
  goto LAB_00442430;
LAB_00442555:
  do {
    if (ppsVar29[1][lVar21] == -2) {
      for (pcVar20 = *(char **)psVar18; pcVar20 != (char *)0x0;
          pcVar20 = *(char **)(*(long *)(pcVar20 + 0x20) + 8)) {
        while( true ) {
          if ((*(uint *)(pcVar20 + 4) & 0x41000) == 0) {
            bVar31 = false;
            goto LAB_004425a0;
          }
          if ((*(uint *)(pcVar20 + 4) & 0x40000) != 0) break;
          pcVar20 = *(char **)(pcVar20 + 0x10);
          if (pcVar20 == (char *)0x0) goto LAB_0044259b;
        }
      }
LAB_0044259b:
      bVar31 = true;
LAB_004425a0:
      pcVar24 = pcVar32;
      do {
        while( true ) {
          if ((*(uint *)(pcVar24 + 4) & 0x41000) == 0) {
            if (!bVar31) {
              iVar15 = sqlite3ExprCompare_part_0(0);
              if (iVar15 == 0) goto LAB_004425d8;
              goto LAB_00442540;
            }
            goto LAB_004425cf;
          }
          if ((*(uint *)(pcVar24 + 4) & 0x40000) != 0) break;
          pcVar24 = *(char **)(pcVar24 + 0x10);
          if (pcVar24 == (char *)0x0) goto LAB_004425cf;
        }
        pcVar24 = *(char **)(*(long *)(pcVar24 + 0x20) + 8);
      } while (pcVar24 != (char *)0x0);
LAB_004425cf:
      if (pcVar24 == pcVar20) {
LAB_004425d8:
        bVar9 = *(byte *)((long)ppsVar29 + 99);
        goto joined_r0x004426f6;
      }
    }
LAB_00442540:
    lVar21 = lVar21 + 1;
    psVar18 = psVar18 + 0xc;
  } while ((int)lVar21 < (int)(uint)*(ushort *)((long)ppsVar29 + 0x5e));
  iVar19 = iVar19 + 1;
  piVar22 = piVar22 + 6;
  if (*piVar7 <= iVar19) goto LAB_004423c9;
  goto LAB_00442380;
LAB_004423c9:
  bVar9 = *(byte *)((long)ppsVar29 + 99);
LAB_004423eb:
  if ((~bVar9 & 3) == 0) {
LAB_00442701:
    *(undefined4 *)(puVar5 + 5) = 0x100;
    *(byte *)((long)puVar5 + 0x11) = bVar23;
    *(ushort *)((long)puVar5 + 0x14) = uVar3 + 0x10;
  }
  else {
    if (((bVar9 & 0x20) == 0) &&
       (uVar17 = *(ulong *)(lVar1 + 0x58) & (ulong)ppsVar29[0xd], uVar17 != 0)) {
LAB_004428f9:
      *(undefined4 *)(puVar5 + 5) = 0x200;
    }
    else {
LAB_0044240a:
      *(undefined4 *)(puVar5 + 5) = 0x240;
      uVar17 = 0;
    }
    if ((((*(byte *)(lVar28 + 0x30) & 0x80) == 0) && (ppsVar29[9] == (short *)0x0)) &&
       ((*(byte *)(lVar1 + 0x3d) & 2) == 0)) {
      if ((uVar17 != 0) || ((bVar9 & 4) != 0)) goto LAB_0044248a;
      sVar10 = *(short *)((long)ppsVar29 + 0x5c);
      sVar13 = *(short *)(lVar28 + 0x3c);
      if (((sVar13 <= sVar10) ||
          (((*(byte *)((long)puVar27 + 0x3c) & 4) != 0 || (DAT_004d9167 == '\0')))) ||
         ((*(byte *)(*(long *)*puVar27 + 0x5c) & 0x20) != 0)) goto LAB_0044248a;
      *(undefined1 *)((long)puVar5 + 0x11) = 0;
      *(ushort *)((long)puVar5 + 0x14) = uVar3 + 1 + (short)((sVar10 * 0xf) / (int)sVar13);
    }
    else {
LAB_00442430:
      *(byte *)((long)puVar5 + 0x11) = bVar23;
      sVar10 = uVar3 + 1 +
               (short)((*(short *)((long)ppsVar29 + 0x5c) * 0xf) / (int)*(short *)(lVar28 + 0x3c));
      *(short *)((long)puVar5 + 0x14) = sVar10;
      if (uVar17 != 0) {
        iVar14 = uVar3 + 0x10;
        uVar17 = (ulong)*(uint *)((long)puVar27 + 0x7c);
        if (0 < (int)*(uint *)((long)puVar27 + 0x7c)) {
          uVar4 = *(undefined4 *)(lVar1 + 0x40);
          lVar21 = 0;
          do {
            while( true ) {
              plVar30 = (long *)(lVar21 * 0x38 + puVar27[0x11]);
              sStack_c4 = 0;
              local_d8 = (undefined1  [16])0x0;
              pcStack_e0 = exprIdxCover;
              local_f8 = ppsVar29;
              local_f0 = uVar4;
              local_c0 = &local_f8;
              if (*plVar30 != 0) {
                walkExpr();
                uVar17 = extraout_RDX;
                if (sStack_c4 != 0) goto LAB_0044285a;
              }
              if (0 < (short)*(ushort *)(plVar30 + 2)) break;
              iVar14 = iVar14 + (uint)*(ushort *)(plVar30 + 2);
              lVar21 = lVar21 + 1;
              if (*(int *)((long)puVar27 + 0x7c) <= (int)lVar21) goto LAB_0044285a;
            }
            iVar19 = iVar14 + -0x14;
            iVar14 = iVar14 + -1;
            if ((*(byte *)((long)plVar30 + 0x14) & 0x82) != 0) {
              iVar14 = iVar19;
            }
            lVar21 = lVar21 + 1;
          } while ((int)lVar21 < *(int *)((long)puVar27 + 0x7c));
LAB_0044285a:
          sVar10 = *(short *)((long)puVar5 + 0x14);
        }
        uVar11 = sqlite3LogEstAdd((int)sVar10,(int)(short)iVar14,uVar17,iVar14);
        *(undefined2 *)((long)puVar5 + 0x14) = uVar11;
      }
    }
  }
  whereLoopOutputAdjust_isra_0
            (*(undefined4 *)(lVar6 + 0x14),*(undefined8 *)(lVar6 + 0x20),puVar5,(int)(short)uVar3);
  iVar14 = whereLoopInsert(param_1,puVar5);
  *(ushort *)((long)puVar5 + 0x16) = uVar3;
  if (iVar14 != 0) goto LAB_004424bc;
LAB_0044248a:
  *(undefined1 *)(param_1 + 5) = 0;
  iVar14 = whereLoopAddBtreeIndex(param_1,lVar1,ppsVar29,0);
  if ((char)param_1[5] == '\x01') {
    *(uint *)(lVar28 + 0x30) = *(uint *)(lVar28 + 0x30) | 0x100;
  }
  if ((*(byte *)(lVar1 + 0x3d) & 2) != 0) goto LAB_004424bc;
LAB_0044265c:
  ppsVar29 = (short **)ppsVar29[5];
  if ((iVar14 != 0) || (ppsVar29 == (short **)0x0)) goto LAB_004424bc;
  bVar2 = bVar2 + 1;
  psVar18 = ppsVar29[9];
  goto LAB_004422c0;
}

