
ulong codeEqualityTerm(long *param_1,long *param_2,long param_3,int param_4,uint param_5,
                      uint param_6)

{
  long lVar1;
  int *piVar2;
  ushort uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  undefined8 uVar8;
  undefined4 uVar9;
  int iVar10;
  undefined8 *puVar11;
  undefined8 *puVar12;
  long lVar13;
  long lVar14;
  int *piVar15;
  int *piVar16;
  undefined4 uVar17;
  int iVar18;
  uint uVar19;
  char *pcVar20;
  undefined4 *puVar21;
  int iVar22;
  int iVar23;
  long lVar24;
  int iVar25;
  ulong uVar26;
  long lVar27;
  long lVar28;
  long in_FS_OFFSET;
  undefined8 local_98;
  long local_80;
  uint local_58;
  undefined4 local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  pcVar20 = (char *)*param_2;
  if ((*pcVar20 - 0x2dU & 0xf7) == 0) {
    param_6 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(pcVar20 + 0x18),param_6);
    goto LAB_004766ff;
  }
  lVar4 = param_1[2];
  if (*pcVar20 == '2') {
    sqlite3VdbeAddOp3(lVar4,0x49,0,param_6,0);
    goto LAB_004766ff;
  }
  lVar5 = *(long *)(param_3 + 0x50);
  local_58 = param_5;
  if ((((*(byte *)(lVar5 + 0x29) & 4) == 0) && (*(long *)(lVar5 + 0x20) != 0)) &&
     (*(char *)(*(long *)(*(long *)(lVar5 + 0x20) + 0x38) + (long)param_4) != '\0')) {
    local_58 = param_5 ^ 1;
  }
  if (param_4 != 0) {
    puVar11 = *(undefined8 **)(lVar5 + 0x38);
    puVar12 = puVar11 + param_4;
    do {
      if (((undefined8 *)*puVar11 != (undefined8 *)0x0) && (*(char **)*puVar11 == pcVar20)) {
        disableTerm(param_3,param_2);
        uVar26 = (ulong)param_6;
        goto LAB_00476721;
      }
      puVar11 = puVar11 + 1;
    } while (puVar11 != puVar12);
  }
  if (param_4 < (int)(uint)*(ushort *)(lVar5 + 0x2c)) {
    iVar22 = 0;
    puVar12 = (undefined8 *)(*(long *)(lVar5 + 0x38) + (long)param_4 * 8);
    do {
      puVar11 = (undefined8 *)*puVar12;
      puVar12 = puVar12 + 1;
      iVar22 = iVar22 + (uint)(pcVar20 == (char *)*puVar11);
    } while ((undefined8 *)
             (*(long *)(lVar5 + 0x38) + 8 +
             ((ulong)(((uint)*(ushort *)(lVar5 + 0x2c) - param_4) - 1) + (long)param_4) * 8) !=
             puVar12);
  }
  else {
    iVar22 = 0;
  }
  if (((pcVar20[5] & 8U) == 0) || (**(int **)(*(long *)(pcVar20 + 0x20) + 0x20) == 1)) {
    iVar10 = sqlite3FindInIndex(param_1,pcVar20,4,0,0,&local_44);
    local_80 = 0;
    uVar9 = local_44;
LAB_00476489:
    uVar19 = local_58 ^ 1;
    if (iVar10 != 4) {
      uVar19 = local_58;
    }
    local_58 = uVar19;
  }
  else {
    lVar27 = *param_1;
    lVar14 = exprDup(lVar27,pcVar20,0,0);
    if (*(char *)(lVar27 + 99) == '\0') {
      uVar19 = (uint)*(ushort *)(lVar5 + 0x2c);
      lVar13 = *(long *)(*(long *)(lVar14 + 0x20) + 0x20);
      lVar6 = *(long *)(*(long *)(lVar14 + 0x10) + 0x20);
      if (param_4 < (int)(uint)*(ushort *)(lVar5 + 0x2c)) {
        piVar15 = (int *)0x0;
        lVar28 = (long)param_4 << 3;
        local_98 = 0;
        iVar10 = param_4;
        do {
          puVar12 = *(undefined8 **)(*(long *)(lVar5 + 0x38) + lVar28);
          if (pcVar20 == (char *)*puVar12) {
            lVar24 = (long)*(int *)((long)puVar12 + 0x24) * 0x18;
            lVar1 = lVar13 + lVar24;
            lVar7 = *(long *)(lVar1 + -0x10);
            if (lVar7 != 0) {
              local_98 = sqlite3ExprListAppend(param_1,local_98,lVar7);
              lVar24 = lVar24 + lVar6;
              *(undefined8 *)(lVar1 + -0x10) = 0;
              piVar15 = (int *)sqlite3ExprListAppend
                                         (param_1,piVar15,*(undefined8 *)(lVar24 + -0x10));
              *(undefined8 *)(lVar24 + -0x10) = 0;
              uVar19 = (uint)*(ushort *)(lVar5 + 0x2c);
            }
          }
          iVar10 = iVar10 + 1;
          lVar28 = lVar28 + 8;
        } while (iVar10 < (int)uVar19);
      }
      else {
        local_98 = 0;
        piVar15 = (int *)0x0;
      }
      if (lVar13 != 0) {
        exprListDeleteNN(lVar27,lVar13);
      }
      if (lVar6 != 0) {
        exprListDeleteNN();
      }
      *(int **)(*(long *)(lVar14 + 0x10) + 0x20) = piVar15;
      lVar13 = *(long *)(lVar14 + 0x20);
      *(undefined8 *)(lVar13 + 0x20) = local_98;
      if ((piVar15 != (int *)0x0) && (*piVar15 == 1)) {
        uVar8 = *(undefined8 *)(piVar15 + 2);
        piVar15[2] = 0;
        piVar15[3] = 0;
        sqlite3ExprDeleteNN();
        *(undefined8 *)(lVar14 + 0x10) = uVar8;
        lVar13 = *(long *)(lVar14 + 0x20);
      }
      piVar15 = *(int **)(lVar13 + 0x48);
      if ((piVar15 == (int *)0x0) || (iVar10 = *piVar15, iVar10 < 1)) {
        if (*(char *)(lVar27 + 99) == '\0') {
          local_80 = sqlite3DbMallocZero(*param_1,(long)iVar22 << 2);
          iVar10 = sqlite3FindInIndex(param_1,lVar14,4,0,local_80,&local_44);
          *(undefined4 *)(*param_2 + 0x2c) = local_44;
          uVar9 = local_44;
          goto LAB_00476b8e;
        }
      }
      else {
        piVar16 = piVar15 + 7;
        piVar2 = piVar16 + (long)iVar10 * 6;
        if (((long)iVar10 * 3 & 1U) == 0) goto LAB_00476b00;
        *(undefined2 *)piVar16 = 0;
        for (piVar16 = piVar15 + 0xd; piVar2 != piVar16; piVar16 = piVar16 + 0xc) {
LAB_00476b00:
          *(undefined2 *)piVar16 = 0;
          *(undefined2 *)(piVar16 + 6) = 0;
        }
        if (*(char *)(lVar27 + 99) == '\0') {
          local_80 = sqlite3DbMallocZero(*param_1,(long)iVar22 << 2);
          iVar10 = sqlite3FindInIndex(param_1,lVar14,4,0,local_80,&local_44);
          *(undefined4 *)(*param_2 + 0x2c) = local_44;
          uVar9 = local_44;
LAB_00476b8e:
          sqlite3ExprDeleteNN(lVar27,lVar14);
          pcVar20 = (char *)*param_2;
          goto LAB_00476489;
        }
      }
LAB_004769eb:
      sqlite3ExprDeleteNN(lVar27,lVar14);
      uVar9 = 0;
      local_80 = 0;
      iVar10 = 5;
      pcVar20 = (char *)*param_2;
    }
    else {
      if (lVar14 != 0) goto LAB_004769eb;
      uVar9 = 0;
      local_80 = 0;
      iVar10 = 5;
      pcVar20 = (char *)*param_2;
    }
  }
  sqlite3VdbeAddOp3(lVar4,(-(local_58 == 0) & 4U) + 0x22,uVar9,0,0);
  uVar19 = *(uint *)(lVar5 + 0x28);
  iVar23 = *(int *)(param_3 + 0x40);
  *(uint *)(lVar5 + 0x28) = uVar19 | 0x800;
  if (iVar23 == 0) {
    iVar18 = *(int *)((long)param_1 + 0x44) + -1;
    *(int *)((long)param_1 + 0x44) = iVar18;
    *(int *)(param_3 + 0x10) = iVar18;
  }
  if ((param_4 != 0) && ((uVar19 & 0x100000) == 0)) {
    *(uint *)(lVar5 + 0x28) = uVar19 | 0x40800;
  }
  lVar27 = *(long *)(param_3 + 0x48);
  *(int *)(param_3 + 0x40) = iVar23 + iVar22;
  lVar14 = *param_1;
  lVar13 = sqlite3DbRealloc(lVar14,lVar27,(long)(iVar23 + iVar22) * 0x14);
  if (lVar13 == 0) {
    if (lVar27 != 0) {
      sqlite3DbFreeNN(lVar14,lVar27);
    }
    *(undefined8 *)(param_3 + 0x48) = 0;
    *(undefined4 *)(param_3 + 0x40) = 0;
  }
  else {
    uVar3 = *(ushort *)(lVar5 + 0x2c);
    uVar19 = (uint)uVar3;
    *(long *)(param_3 + 0x48) = lVar13;
    if (param_4 < (int)(uint)uVar3) {
      puVar21 = (undefined4 *)(lVar13 + (long)iVar23 * 0x14);
      iVar22 = 0;
      lVar27 = (long)param_4 << 3;
      iVar23 = param_4;
      do {
        while ((char *)**(undefined8 **)(*(long *)(lVar5 + 0x38) + lVar27) != pcVar20) {
          iVar23 = iVar23 + 1;
          lVar27 = lVar27 + 8;
          if ((int)uVar19 <= iVar23) goto LAB_0047668e;
        }
        iVar25 = (param_6 - param_4) + iVar23;
        iVar18 = *(int *)(lVar4 + 0x98);
        if (iVar10 == 1) {
          if (iVar18 < *(int *)(lVar4 + 0x9c)) {
            *(int *)(lVar4 + 0x98) = iVar18 + 1;
            lVar13 = (long)iVar18;
            lVar14 = *(long *)(lVar4 + 0x90);
            *(undefined4 *)(lVar14 + 4 + lVar13 * 0x18) = uVar9;
            *(int *)(lVar14 + 8 + lVar13 * 0x18) = iVar25;
            *(undefined4 *)(lVar14 + 0xc + lVar13 * 0x18) = 0;
            *(undefined8 *)(lVar14 + 0x10 + lVar13 * 0x18) = 0;
            *(undefined4 *)(lVar14 + lVar13 * 0x18) = 0x85;
          }
          else {
            iVar18 = growOp3(lVar4,0x85,uVar9,iVar25,0);
          }
        }
        else {
          uVar17 = 0;
          if (local_80 != 0) {
            uVar17 = *(undefined4 *)(local_80 + (long)iVar22 * 4);
            iVar22 = iVar22 + 1;
          }
          if (iVar18 < *(int *)(lVar4 + 0x9c)) {
            *(int *)(lVar4 + 0x98) = iVar18 + 1;
            lVar13 = (long)iVar18;
            lVar14 = *(long *)(lVar4 + 0x90);
            *(undefined4 *)(lVar14 + 4 + lVar13 * 0x18) = uVar9;
            *(undefined4 *)(lVar14 + 8 + lVar13 * 0x18) = uVar17;
            *(int *)(lVar14 + 0xc + lVar13 * 0x18) = iVar25;
            *(undefined8 *)(lVar14 + 0x10 + lVar13 * 0x18) = 0;
            *(undefined4 *)(lVar14 + lVar13 * 0x18) = 0x5c;
          }
          else {
            iVar18 = growOp3(lVar4,0x5c,uVar9,uVar17,iVar25);
          }
        }
        puVar21[1] = iVar18;
        sqlite3VdbeAddOp3(lVar4,0x32,iVar25);
        if (param_4 == iVar23) {
          *puVar21 = uVar9;
          *(char *)(puVar21 + 4) = '\x05' - (char)local_58;
          if (param_4 == 0) {
            puVar21[3] = 0;
          }
          else {
            puVar21[3] = param_4;
            puVar21[2] = param_6 - param_4;
          }
        }
        else {
          *(undefined1 *)(puVar21 + 4) = 0xb3;
        }
        uVar19 = (uint)*(ushort *)(lVar5 + 0x2c);
        iVar23 = iVar23 + 1;
        puVar21 = puVar21 + 5;
        lVar27 = lVar27 + 8;
      } while (iVar23 < (int)(uint)*(ushort *)(lVar5 + 0x2c));
    }
LAB_0047668e:
    if ((param_4 != 0) && ((*(ushort *)(lVar5 + 0x29) & 0x1004) == 0)) {
      sqlite3VdbeAddOp3(lVar4,0x7b,*(undefined4 *)(param_3 + 8),0,param_4);
    }
  }
  if (local_80 != 0) {
    sqlite3DbFreeNN(*param_1);
  }
LAB_004766ff:
  uVar26 = (ulong)param_6;
  if (((*(byte *)(*(long *)(param_3 + 0x50) + 0x2a) & 0x20) == 0) ||
     ((*(byte *)((long)param_2 + 0x15) & 8) == 0)) {
    disableTerm(param_3,param_2);
  }
LAB_00476721:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar26 & 0xffffffff;
}

