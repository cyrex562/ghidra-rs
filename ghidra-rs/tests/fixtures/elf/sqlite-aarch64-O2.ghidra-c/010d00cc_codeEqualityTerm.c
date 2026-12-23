
int codeEqualityTerm(long *param_1,long *param_2,long param_3,uint param_4,uint param_5,int param_6)

{
  undefined8 *puVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined4 uVar4;
  char cVar5;
  ushort uVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int *piVar10;
  long lVar11;
  int iVar12;
  long lVar13;
  uint *puVar14;
  undefined4 *puVar15;
  undefined8 uVar16;
  undefined1 uVar17;
  ulong uVar18;
  undefined8 *puVar19;
  undefined1 *puVar20;
  long lVar21;
  long lVar22;
  ulong uVar23;
  ulong uVar24;
  long lVar25;
  uint *puVar26;
  ulong uVar27;
  uint uVar28;
  int iVar29;
  long lVar30;
  long lVar31;
  long lVar32;
  char *pcVar33;
  long *plVar34;
  undefined4 *puVar35;
  int *piVar36;
  long lVar37;
  undefined8 *local_78;
  undefined4 local_64;
  
  pcVar33 = (char *)*param_2;
  cVar5 = *pcVar33;
  if (cVar5 == '5') {
LAB_010d0120:
    param_6 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(pcVar33 + 0x18),param_6);
    goto LAB_010d0134;
  }
  lVar31 = param_1[2];
  if (cVar5 == '2') {
    iVar7 = *(int *)(lVar31 + 0x98);
    if (iVar7 < *(int *)(lVar31 + 0x9c)) {
      puVar19 = (undefined8 *)(*(long *)(lVar31 + 0x90) + (long)iVar7 * 0x18);
      *(int *)(lVar31 + 0x98) = iVar7 + 1;
      *puVar19 = 0x49;
      *(int *)(puVar19 + 1) = param_6;
      *(undefined4 *)((long)puVar19 + 0xc) = 0;
      puVar19[2] = 0;
    }
    else {
      growOp3(lVar31,0x49,0,param_6,0);
    }
    goto LAB_010d0134;
  }
  if (cVar5 == '-') goto LAB_010d0120;
  lVar37 = *(long *)(param_3 + 0x50);
  if (((*(byte *)(lVar37 + 0x29) >> 2 & 1) == 0) && (*(long *)(lVar37 + 0x20) != 0)) {
    param_5 = param_5 ^ *(char *)(*(long *)(*(long *)(lVar37 + 0x20) + 0x38) + (long)(int)param_4)
                        != '\0';
  }
  if (0 < (int)param_4) {
    uVar18 = (ulong)param_4;
    puVar19 = *(undefined8 **)(lVar37 + 0x38);
    do {
      if (((undefined8 *)*puVar19 != (undefined8 *)0x0) && (*(char **)*puVar19 == pcVar33))
      goto LAB_010d01e0;
      uVar18 = uVar18 - 1;
      puVar19 = puVar19 + 1;
    } while (uVar18 != 0);
  }
  uVar6 = *(ushort *)(lVar37 + 0x2c);
  if ((int)param_4 < (int)(uint)uVar6) {
    lVar21 = (long)(int)param_4;
    uVar24 = (ulong)uVar6 - lVar21;
    if (uVar24 < 2) {
      uVar18 = 0;
    }
    else {
      lVar13 = lVar21 * 8;
      iVar7 = 0;
      iVar8 = 0;
      lVar21 = (uVar24 & 0xfffffffffffffffe) + lVar21;
      uVar18 = uVar24 & 0xfffffffffffffffe;
      puVar19 = (undefined8 *)(*(long *)(lVar37 + 0x38) + lVar13 + 8);
      do {
        puVar1 = puVar19 + -1;
        puVar3 = (undefined8 *)*puVar19;
        puVar19 = puVar19 + 2;
        if (*(char **)*puVar1 == pcVar33) {
          iVar7 = iVar7 + 1;
        }
        if ((char *)*puVar3 == pcVar33) {
          iVar8 = iVar8 + 1;
        }
        uVar18 = uVar18 - 2;
      } while (uVar18 != 0);
      uVar18 = (ulong)(uint)(iVar8 + iVar7);
      if (uVar24 == (uVar24 & 0xfffffffffffffffe)) goto LAB_010d02d0;
    }
    lVar13 = (ulong)uVar6 - lVar21;
    puVar19 = (undefined8 *)(*(long *)(lVar37 + 0x38) + lVar21 * 8);
    do {
      uVar28 = (uint)uVar18;
      if (*(char **)*puVar19 == pcVar33) {
        uVar28 = uVar28 + 1;
      }
      uVar18 = (ulong)uVar28;
      lVar13 = lVar13 + -1;
      puVar19 = puVar19 + 1;
    } while (lVar13 != 0);
  }
  else {
    uVar18 = 0;
  }
LAB_010d02d0:
  local_64 = 0;
  if ((((byte)pcVar33[5] >> 3 & 1) == 0) || (**(int **)(*(long *)(pcVar33 + 0x20) + 0x20) == 1)) {
    iVar7 = sqlite3FindInIndex(param_1,pcVar33,4,0,0,&local_64);
    local_78 = (undefined8 *)0x0;
  }
  else {
    lVar13 = *param_1;
    lVar21 = exprDup(lVar13,pcVar33,0,0);
    if (*(char *)(lVar13 + 99) == '\0') {
      uVar24 = (ulong)*(ushort *)(lVar37 + 0x2c);
      lVar25 = *(long *)(*(long *)(lVar21 + 0x20) + 0x20);
      lVar22 = *(long *)(*(long *)(lVar21 + 0x10) + 0x20);
      if ((int)param_4 < (int)(uint)*(ushort *)(lVar37 + 0x2c)) {
        piVar10 = (int *)0x0;
        piVar36 = (int *)0x0;
        lVar30 = (long)(int)param_4;
        do {
          puVar19 = *(undefined8 **)(*(long *)(lVar37 + 0x38) + lVar30 * 8);
          if ((char *)*puVar19 == pcVar33) {
            lVar32 = (long)*(int *)((long)puVar19 + 0x24) + -1;
            plVar34 = (long *)(lVar25 + 8 + lVar32 * 0x18);
            lVar11 = *plVar34;
            if (lVar11 != 0) {
              if (piVar10 == (int *)0x0) {
                piVar10 = (int *)sqlite3ExprListAppendNew(*param_1,lVar11);
              }
              else {
                iVar7 = *piVar10;
                if (iVar7 < piVar10[1]) {
                  *piVar10 = iVar7 + 1;
                  (piVar10 + (long)iVar7 * 6 + 4)[0] = 0;
                  (piVar10 + (long)iVar7 * 6 + 4)[1] = 0;
                  (piVar10 + (long)iVar7 * 6 + 6)[0] = 0;
                  (piVar10 + (long)iVar7 * 6 + 6)[1] = 0;
                  *(long *)(piVar10 + (long)iVar7 * 6 + 2) = lVar11;
                }
                else {
                  piVar10 = (int *)sqlite3ExprListAppendGrow(*param_1);
                }
              }
              puVar19 = (undefined8 *)(lVar22 + 8 + lVar32 * 0x18);
              *plVar34 = 0;
              uVar16 = *puVar19;
              if (piVar36 == (int *)0x0) {
                piVar36 = (int *)sqlite3ExprListAppendNew(*param_1,uVar16);
              }
              else {
                iVar7 = *piVar36;
                if (iVar7 < piVar36[1]) {
                  *piVar36 = iVar7 + 1;
                  (piVar36 + (long)iVar7 * 6 + 4)[0] = 0;
                  (piVar36 + (long)iVar7 * 6 + 4)[1] = 0;
                  (piVar36 + (long)iVar7 * 6 + 6)[0] = 0;
                  (piVar36 + (long)iVar7 * 6 + 6)[1] = 0;
                  *(undefined8 *)(piVar36 + (long)iVar7 * 6 + 2) = uVar16;
                }
                else {
                  piVar36 = (int *)sqlite3ExprListAppendGrow(*param_1,piVar36);
                }
              }
              uVar24 = (ulong)*(ushort *)(lVar37 + 0x2c);
              *puVar19 = 0;
            }
          }
          lVar30 = lVar30 + 1;
        } while (lVar30 < (long)uVar24);
      }
      else {
        piVar36 = (int *)0x0;
        piVar10 = (int *)0x0;
      }
      if (lVar25 != 0) {
        exprListDeleteNN(lVar13);
      }
      if (lVar22 != 0) {
        exprListDeleteNN(lVar13);
      }
      *(int **)(*(long *)(lVar21 + 0x10) + 0x20) = piVar36;
      *(int **)(*(long *)(lVar21 + 0x20) + 0x20) = piVar10;
      if ((piVar36 != (int *)0x0) && (*piVar36 == 1)) {
        lVar22 = *(long *)(lVar21 + 0x10);
        uVar16 = *(undefined8 *)(piVar36 + 2);
        piVar36[2] = 0;
        piVar36[3] = 0;
        if (lVar22 != 0) {
          sqlite3ExprDeleteNN(lVar13);
        }
        *(undefined8 *)(lVar21 + 0x10) = uVar16;
      }
      puVar14 = *(uint **)(*(long *)(lVar21 + 0x20) + 0x48);
      if (puVar14 != (uint *)0x0) {
        uVar28 = *puVar14;
        uVar24 = (ulong)uVar28;
        if (0 < (int)uVar28) {
          if (uVar28 == 1) {
            uVar23 = 0;
          }
          else {
            uVar23 = uVar24 & 0x7ffffffe;
            uVar27 = uVar24 & 0x7ffffffe;
            puVar26 = puVar14 + 0xd;
            do {
              uVar27 = uVar27 - 2;
              *(undefined2 *)(puVar26 + -6) = 0;
              *(undefined2 *)puVar26 = 0;
              puVar26 = puVar26 + 0xc;
            } while (uVar27 != 0);
            if (uVar23 == uVar24) goto LAB_010d0584;
          }
          lVar22 = uVar24 - uVar23;
          puVar14 = puVar14 + uVar23 * 6 + 7;
          do {
            lVar22 = lVar22 + -1;
            *(undefined2 *)puVar14 = 0;
            puVar14 = puVar14 + 6;
          } while (lVar22 != 0);
        }
      }
LAB_010d0584:
      if (*(char *)(lVar13 + 99) == '\0') {
        local_78 = (undefined8 *)sqlite3DbMallocZero(*param_1,uVar18 << 2);
        iVar8 = sqlite3FindInIndex(param_1,lVar21,4,0,local_78,&local_64);
        *(undefined4 *)(*param_2 + 0x2c) = local_64;
      }
      else {
        local_78 = (undefined8 *)0x0;
        iVar8 = 5;
      }
LAB_010d05d0:
      iVar7 = iVar8;
      sqlite3ExprDeleteNN(lVar13,lVar21);
    }
    else {
      iVar7 = 5;
      local_78 = (undefined8 *)0x0;
      iVar8 = 5;
      if (lVar21 != 0) goto LAB_010d05d0;
    }
    pcVar33 = (char *)*param_2;
  }
  uVar4 = local_64;
  iVar8 = *(int *)(lVar31 + 0x98);
  uVar17 = 0x26;
  if (param_5 != (iVar7 == 4)) {
    uVar17 = 0x22;
  }
  if (iVar8 < *(int *)(lVar31 + 0x9c)) {
    puVar20 = (undefined1 *)(*(long *)(lVar31 + 0x90) + (long)iVar8 * 0x18);
    *(int *)(lVar31 + 0x98) = iVar8 + 1;
    *puVar20 = uVar17;
    *(undefined2 *)(puVar20 + 2) = 0;
    *(undefined4 *)(puVar20 + 4) = local_64;
    puVar20[1] = 0;
    *(undefined8 *)(puVar20 + 8) = 0;
    *(undefined8 *)(puVar20 + 0x10) = 0;
  }
  else {
    growOp3(lVar31,uVar17,local_64,0,0);
  }
  uVar28 = *(uint *)(lVar37 + 0x28);
  *(uint *)(lVar37 + 0x28) = uVar28 | 0x800;
  if (*(int *)(param_3 + 0x40) == 0) {
    iVar8 = *(int *)((long)param_1 + 0x44) + -1;
    *(int *)((long)param_1 + 0x44) = iVar8;
    *(int *)(param_3 + 0x10) = iVar8;
  }
  if ((0 < (int)param_4) && ((uVar28 >> 0x14 & 1) == 0)) {
    *(uint *)(lVar37 + 0x28) = uVar28 | 0x40800;
  }
  iVar8 = *(int *)(param_3 + 0x40);
  lVar21 = (long)iVar8 + (long)(int)uVar18;
  *(int *)(param_3 + 0x40) = (int)lVar21;
  lVar21 = sqlite3DbReallocOrFree(*param_1,*(undefined8 *)(param_3 + 0x48),lVar21 * 0x14);
  *(long *)(param_3 + 0x48) = lVar21;
  if (lVar21 == 0) {
    *(undefined4 *)(param_3 + 0x40) = 0;
  }
  else {
    uVar18 = (ulong)*(ushort *)(lVar37 + 0x2c);
    if ((int)param_4 < (int)(uint)*(ushort *)(lVar37 + 0x2c)) {
      lVar13 = 0;
      puVar35 = (undefined4 *)(lVar21 + (long)iVar8 * 0x14);
      iVar8 = 0;
      uVar17 = 4;
      if (param_5 == (iVar7 == 4)) {
        uVar17 = 5;
      }
      lVar21 = (long)(int)param_4;
      iVar29 = param_6;
      do {
        if ((char *)**(undefined8 **)(*(long *)(lVar37 + 0x38) + lVar21 * 8) == pcVar33) {
          if (iVar7 == 1) {
            iVar9 = *(int *)(lVar31 + 0x98);
            if (*(int *)(lVar31 + 0x9c) <= iVar9) {
              uVar16 = 0x85;
              iVar12 = iVar29;
              iVar9 = 0;
              goto LAB_010d0814;
            }
            puVar15 = (undefined4 *)(*(long *)(lVar31 + 0x90) + (long)iVar9 * 0x18);
            *(int *)(lVar31 + 0x98) = iVar9 + 1;
            *puVar15 = 0x85;
            puVar15[1] = uVar4;
            puVar15[2] = iVar29;
            puVar15[3] = 0;
LAB_010d07fc:
            *(undefined8 *)(puVar15 + 4) = 0;
          }
          else {
            if (local_78 == (undefined8 *)0x0) {
              iVar12 = 0;
            }
            else {
              iVar12 = *(int *)((long)local_78 + (long)iVar8 * 4);
              iVar8 = iVar8 + 1;
            }
            iVar9 = *(int *)(lVar31 + 0x98);
            if (iVar9 < *(int *)(lVar31 + 0x9c)) {
              puVar15 = (undefined4 *)(*(long *)(lVar31 + 0x90) + (long)iVar9 * 0x18);
              *(int *)(lVar31 + 0x98) = iVar9 + 1;
              *puVar15 = 0x5c;
              puVar15[1] = uVar4;
              puVar15[2] = iVar12;
              puVar15[3] = iVar29;
              goto LAB_010d07fc;
            }
            uVar16 = 0x5c;
            iVar9 = iVar29;
LAB_010d0814:
            iVar9 = growOp3(lVar31,uVar16,uVar4,iVar12,iVar9);
          }
          iVar12 = *(int *)(lVar31 + 0x98);
          iVar2 = *(int *)(lVar31 + 0x9c);
          puVar35[1] = iVar9;
          if (iVar12 < iVar2) {
            puVar15 = (undefined4 *)(*(long *)(lVar31 + 0x90) + (long)iVar12 * 0x18);
            *(int *)(lVar31 + 0x98) = iVar12 + 1;
            *puVar15 = 0x32;
            puVar15[1] = iVar29;
            *(undefined8 *)(puVar15 + 2) = 0;
            *(undefined8 *)(puVar15 + 4) = 0;
            if (lVar13 != 0) goto LAB_010d0724;
LAB_010d0850:
            *puVar35 = uVar4;
            *(undefined1 *)(puVar35 + 4) = uVar17;
            if ((int)param_4 < 1) {
              puVar35[3] = 0;
            }
            else {
              puVar35[2] = param_6 - param_4;
              puVar35[3] = param_4;
            }
          }
          else {
            growOp3(lVar31,0x32,iVar29,0,0);
            if (lVar13 == 0) goto LAB_010d0850;
LAB_010d0724:
            *(undefined1 *)(puVar35 + 4) = 0xb3;
          }
          uVar18 = (ulong)*(ushort *)(lVar37 + 0x2c);
          puVar35 = puVar35 + 5;
        }
        lVar21 = lVar21 + 1;
        lVar13 = lVar13 + -1;
        iVar29 = iVar29 + 1;
      } while (lVar21 < (long)uVar18);
    }
    if ((0 < (int)param_4) && ((*(ushort *)(lVar37 + 0x29) & 0x1004) == 0)) {
      iVar7 = *(int *)(lVar31 + 0x98);
      uVar4 = *(undefined4 *)(param_3 + 8);
      if (iVar7 < *(int *)(lVar31 + 0x9c)) {
        puVar35 = (undefined4 *)(*(long *)(lVar31 + 0x90) + (long)iVar7 * 0x18);
        *(int *)(lVar31 + 0x98) = iVar7 + 1;
        *puVar35 = 0x7b;
        puVar35[1] = uVar4;
        puVar35[2] = 0;
        puVar35[3] = param_4;
        *(undefined8 *)(puVar35 + 4) = 0;
      }
      else {
        growOp3(lVar31,0x7b,uVar4,0);
      }
    }
  }
  if (local_78 == (undefined8 *)0x0) goto LAB_010d0134;
  lVar31 = *param_1;
  if (lVar31 != 0) {
    if (*(long *)(lVar31 + 0x2f8) != 0) {
      measureAllocationSize(lVar31,local_78);
      goto LAB_010d0134;
    }
    if (local_78 < *(undefined8 **)(lVar31 + 0x1e8)) {
      if (*(undefined8 **)(lVar31 + 0x1d8) <= local_78) {
        uVar16 = *(undefined8 *)(lVar31 + 0x1d0);
        *(undefined8 **)(lVar31 + 0x1d0) = local_78;
        *local_78 = uVar16;
        goto LAB_010d0134;
      }
      if (*(undefined8 **)(lVar31 + 0x1e0) <= local_78) {
        uVar16 = *(undefined8 *)(lVar31 + 0x1c0);
        *(undefined8 **)(lVar31 + 0x1c0) = local_78;
        *local_78 = uVar16;
        goto LAB_010d0134;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar7 = (*DAT_01118580)(local_78);
    sqlite3Stat = sqlite3Stat - iVar7;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(local_78);
LAB_010d0134:
  if (((*(byte *)(*(long *)(param_3 + 0x50) + 0x2a) >> 5 & 1) == 0) ||
     ((*(ushort *)((long)param_2 + 0x14) >> 0xb & 1) == 0)) {
LAB_010d01e0:
    disableTerm(param_3,param_2);
  }
  return param_6;
}

