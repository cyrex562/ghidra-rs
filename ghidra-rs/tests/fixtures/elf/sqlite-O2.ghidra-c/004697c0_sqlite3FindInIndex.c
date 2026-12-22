
int sqlite3FindInIndex(long *param_1,long param_2,int param_3,int *param_4,undefined4 *param_5,
                      int *param_6)

{
  undefined2 *puVar1;
  short sVar2;
  ushort uVar3;
  int iVar4;
  int iVar5;
  undefined4 uVar6;
  int *piVar7;
  bool bVar8;
  bool bVar9;
  bool bVar10;
  char cVar11;
  byte bVar12;
  char cVar13;
  byte bVar14;
  int iVar15;
  int iVar16;
  int iVar17;
  int iVar18;
  uint uVar19;
  int *piVar20;
  long lVar21;
  int *piVar22;
  long lVar23;
  undefined8 uVar24;
  long *plVar25;
  long *plVar26;
  char *pcVar27;
  undefined1 *puVar28;
  int iVar29;
  ulong uVar30;
  char *pcVar31;
  uint *puVar32;
  uint uVar33;
  undefined8 *puVar34;
  byte bVar35;
  long lVar36;
  ulong uVar37;
  long lVar38;
  int *piVar39;
  long in_FS_OFFSET;
  long *local_c8;
  char local_79;
  undefined1 local_78 [4];
  int local_74;
  code *local_70;
  code *pcStack_68;
  long local_60;
  short local_54;
  undefined4 local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  iVar4 = *(int *)((long)param_1 + 0x34);
  *(int *)((long)param_1 + 0x34) = iVar4 + 1;
  local_c8 = (long *)param_1[2];
  if (local_c8 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    local_c8 = (long *)sqlite3VdbeCreate(param_1);
  }
  if ((param_4 != (int *)0x0) && ((*(byte *)(param_2 + 5) & 8) != 0)) {
    puVar32 = *(uint **)(*(long *)(param_2 + 0x20) + 0x20);
    uVar19 = *puVar32;
    uVar30 = (ulong)uVar19;
    if ((int)uVar19 < 1) {
      uVar33 = 0;
LAB_00469865:
      if (uVar33 != uVar19) goto LAB_0046986e;
    }
    else {
      puVar32 = puVar32 + 2;
      uVar33 = 0;
      do {
        iVar15 = sqlite3ExprCanBeNull(*(undefined8 *)puVar32);
        uVar19 = (uint)uVar30;
        if (iVar15 != 0) goto LAB_00469865;
        uVar33 = uVar33 + 1;
        puVar32 = puVar32 + 6;
      } while (uVar33 != uVar19);
    }
    param_4 = (int *)0x0;
  }
LAB_0046986e:
  if (((((((int)param_1[6] != 0) || ((*(uint *)(param_2 + 4) & 0x820) != 0x800)) ||
        (lVar36 = *(long *)(param_2 + 0x20), *(long *)(lVar36 + 0x50) != 0)) ||
       (((*(byte *)(lVar36 + 4) & 9) != 0 || (*(long *)(lVar36 + 0x60) != 0)))) ||
      (*(long *)(lVar36 + 0x30) != 0)) ||
     (((piVar7 = *(int **)(lVar36 + 0x28), *piVar7 != 1 || (*(long *)(piVar7 + 0xc) != 0)) ||
      (puVar34 = *(undefined8 **)(piVar7 + 10), *(char *)((long)puVar34 + 0x3f) == '\x01'))))
  goto LAB_00469910;
  piVar22 = *(int **)(lVar36 + 0x20);
  iVar15 = *piVar22;
  if (0 < iVar15) {
    piVar20 = piVar22 + 2;
    piVar39 = piVar20 + (long)iVar15 * 6;
    do {
      if (**(char **)piVar20 != -0x5a) goto LAB_00469910;
      piVar20 = piVar20 + 6;
    } while (piVar20 != piVar39);
    puVar34 = *(undefined8 **)(piVar7 + 10);
    iVar15 = *piVar22;
  }
  lVar36 = puVar34[0xc];
  lVar38 = *(long *)(*param_1 + 0x20);
  if (lVar36 == 0) {
    lVar36 = -0x100000;
    iVar29 = -0x8000;
LAB_0046a504:
    uVar6 = *(undefined4 *)(puVar34 + 5);
LAB_0046a50b:
    if (*(char *)(*(long *)(lVar38 + 8 + lVar36) + 0x11) != '\0') {
      lockTable(param_1,iVar29,uVar6,0);
    }
  }
  else {
    if (lVar36 == *(long *)(lVar38 + 0x18)) {
      plVar25 = (long *)param_1[0x14];
      if (plVar25 == (long *)0x0) {
        uVar19 = *(uint *)((long)param_1 + 0x74);
        if ((uVar19 & 1) != 0) goto LAB_0046accb;
        plVar25 = param_1;
      }
      else {
        uVar19 = *(uint *)((long)plVar25 + 0x74);
        if ((uVar19 & 1) != 0) {
LAB_0046accb:
          iVar29 = 0;
          goto LAB_0046a7e4;
        }
      }
      iVar29 = 0;
      *(uint *)((long)plVar25 + 0x74) = uVar19 | 1;
LAB_0046a4fd:
      lVar36 = (long)iVar29 << 5;
      goto LAB_0046a504;
    }
    iVar29 = 0;
    plVar25 = (long *)(lVar38 + 0x38);
    do {
      iVar29 = iVar29 + 1;
      lVar21 = *plVar25;
      plVar25 = plVar25 + 4;
    } while (lVar36 != lVar21);
    uVar19 = 1 << ((byte)iVar29 & 0x1f);
    plVar25 = (long *)param_1[0x14];
    if ((long *)param_1[0x14] == (long *)0x0) {
      plVar25 = param_1;
    }
    if ((*(uint *)((long)plVar25 + 0x74) & uVar19) != 0) {
      if (iVar29 == 1) goto LAB_0046ac3c;
LAB_0046a7e4:
      uVar6 = *(undefined4 *)(puVar34 + 5);
      lVar36 = (long)iVar29 << 5;
      goto LAB_0046a50b;
    }
    *(uint *)((long)plVar25 + 0x74) = *(uint *)((long)plVar25 + 0x74) | uVar19;
    if (iVar29 != 1) goto LAB_0046a4fd;
    sqlite3OpenTempDatabase();
LAB_0046ac3c:
    iVar29 = 1;
  }
  if (iVar15 != 1) {
    if (0 < iVar15) {
      sVar2 = *(short *)(*(long *)(piVar22 + 2) + 0x30);
      goto LAB_0046a557;
    }
    goto LAB_0046a6e7;
  }
  sVar2 = *(short *)(*(long *)(piVar22 + 2) + 0x30);
  if (-1 < sVar2) {
LAB_0046a557:
    pcVar31 = *(char **)(param_2 + 0x10);
    cVar11 = *pcVar31;
    plVar25 = (long *)(piVar22 + 8);
    iVar16 = 0;
    do {
      cVar13 = cVar11;
      if (cVar11 == -0x51) {
        cVar13 = pcVar31[2];
      }
      pcVar27 = pcVar31;
      if (cVar13 == -0x50) {
        if (1 < **(int **)(pcVar31 + 0x20)) goto LAB_0046a65a;
LAB_0046a5a0:
        if (sVar2 < 0) goto LAB_0046a690;
LAB_0046a5ab:
        if (*(short *)((long)puVar34 + 0x36) <= sVar2) goto LAB_0046a690;
        bVar35 = *(byte *)((long)sVar2 * 0x10 + puVar34[1] + 9);
        bVar12 = sqlite3ExprAffinity(pcVar27);
        if ('@' >= (char)bVar12 || '@' >= (char)bVar35) {
          bVar14 = bVar35 | 0x40;
          if ('@' < (char)bVar12) {
            bVar14 = bVar12;
          }
          if ((int)(char)bVar14 - 0x41U < 2) {
            bVar10 = true;
            bVar9 = true;
            goto joined_r0x0046a6c3;
          }
          goto LAB_0046a6ad;
        }
        bVar8 = 'B' < (char)bVar35;
        if ((char)bVar12 < 'C') {
          bVar9 = '@' < (char)bVar12 && '@' < (char)bVar35;
          bVar10 = true;
          if (!bVar8) goto joined_r0x0046a6c3;
        }
        bVar9 = bVar8;
        bVar10 = bVar8;
      }
      else {
        if ((cVar13 != -0x77) || (**(int **)(*(long *)(pcVar31 + 0x20) + 0x20) < 2))
        goto LAB_0046a5a0;
LAB_0046a65a:
        if ((pcVar31[2] == -0x77) || (cVar11 == -0x77)) {
          pcVar27 = *(char **)(*(long *)(*(long *)(pcVar31 + 0x20) + 0x20) + (long)iVar16 * 0x18 + 8
                              );
          goto LAB_0046a5a0;
        }
        pcVar27 = *(char **)(*(long *)(pcVar31 + 0x20) + 8 + (long)iVar16 * 0x18);
        if (-1 < sVar2) goto LAB_0046a5ab;
LAB_0046a690:
        cVar13 = sqlite3ExprAffinity(pcVar27);
        bVar35 = 0x44;
        bVar9 = true;
        bVar10 = true;
        if (cVar13 < 'A') {
LAB_0046a6ad:
          bVar9 = 'B' < (char)bVar35;
          bVar10 = 'B' < (char)bVar35;
        }
      }
joined_r0x0046a6c3:
      if ((iVar15 <= iVar16 + 1) || (iVar16 = iVar16 + 1, !bVar9)) goto LAB_0046a6c9;
      lVar36 = *plVar25;
      plVar25 = plVar25 + 3;
      sVar2 = *(short *)(lVar36 + 0x30);
    } while( true );
  }
  iVar15 = (int)local_c8[0x13];
  if (iVar15 < *(int *)((long)local_c8 + 0x9c)) {
    *(int *)(local_c8 + 0x13) = iVar15 + 1;
    lVar38 = (long)iVar15;
    lVar36 = local_c8[0x12];
    *(undefined8 *)(lVar36 + lVar38 * 0x18) = 0x11;
    *(undefined8 *)(lVar36 + 8 + lVar38 * 0x18) = 0;
    *(undefined8 *)(lVar36 + 0x10 + lVar38 * 0x18) = 0;
  }
  else {
    iVar15 = growOp3(local_c8,0x11,0,0,0);
  }
  sqlite3OpenTable(param_1,iVar4,iVar29,puVar34,100);
  sqlite3VdbeExplain(param_1,0,"USING ROWID SEARCH ON TABLE %s FOR IN-OPERATOR",*puVar34);
  if (iVar15 < 0) {
    iVar15 = (int)local_c8[0x13] + -1;
  }
  puVar28 = &dummy_68;
  if (*(char *)(*local_c8 + 99) == '\0') {
    puVar28 = (undefined1 *)(local_c8[0x12] + (long)iVar15 * 0x18);
  }
  *(int *)(puVar28 + 8) = (int)local_c8[0x13];
  iVar29 = 1;
joined_r0x00469c5f:
  if (param_5 == (undefined4 *)0x0) goto LAB_00469ad0;
LAB_00469c65:
  pcVar31 = *(char **)(param_2 + 0x10);
LAB_00469c6d:
  cVar11 = *pcVar31;
  if (cVar11 == -0x51) {
    cVar11 = pcVar31[2];
  }
  if (cVar11 == -0x50) {
    uVar19 = **(uint **)(pcVar31 + 0x20);
LAB_0046a0b1:
    if ((int)uVar19 < 1) goto LAB_00469ad0;
    lVar38 = (long)(int)uVar19;
    lVar36 = 0;
    if ((uVar19 & 1) != 0) goto LAB_0046a04c;
  }
  else {
    if (cVar11 == -0x77) {
      uVar19 = **(uint **)(*(long *)(pcVar31 + 0x20) + 0x20);
      goto LAB_0046a0b1;
    }
    lVar38 = 1;
LAB_0046a04c:
    *param_5 = 0;
    lVar36 = 1;
    if (lVar38 == 1) goto LAB_00469ad0;
  }
  do {
    param_5[lVar36] = (int)lVar36;
    lVar21 = lVar36 + 1;
    lVar36 = lVar36 + 2;
    param_5[lVar21] = (int)lVar21;
  } while (lVar36 != lVar38);
LAB_00469ad0:
  *param_6 = iVar4;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar29;
LAB_0046a6c9:
  if (bVar10) {
LAB_0046a6e7:
    puVar34 = (undefined8 *)puVar34[2];
    if (puVar34 != (undefined8 *)0x0) {
      do {
        uVar3 = *(ushort *)(puVar34 + 0xc);
        if ((((iVar15 <= (int)(uint)uVar3) && (puVar34[9] == 0)) && (uVar3 < 0x3f)) &&
           ((param_3 == 3 ||
            (((int)(uint)*(ushort *)((long)puVar34 + 0x5e) <= iVar15 &&
             (((int)(uint)uVar3 <= iVar15 || (*(char *)((long)puVar34 + 0x62) != '\0')))))))) {
          if (0 < iVar15) {
            lVar38 = (long)iVar15;
            uVar30 = 0;
            plVar25 = (long *)(piVar22 + 2);
            lVar36 = 0;
            do {
              pcVar31 = *(char **)(param_2 + 0x10);
              cVar11 = *pcVar31;
              cVar13 = cVar11;
              if (cVar11 == -0x51) {
                cVar13 = pcVar31[2];
              }
              if (cVar13 == -0x50) {
                iVar16 = **(int **)(pcVar31 + 0x20);
LAB_0046aa92:
                if (1 < iVar16) {
                  if ((pcVar31[2] == -0x77) || (cVar11 == -0x77)) {
                    pcVar31 = *(char **)(*(long *)(*(long *)(pcVar31 + 0x20) + 0x20) +
                                         (long)(int)lVar36 * 0x18 + 8);
                  }
                  else {
                    pcVar31 = *(char **)(*(long *)(pcVar31 + 0x20) + 8 + (long)(int)lVar36 * 0x18);
                  }
                }
              }
              else if (cVar13 == -0x77) {
                iVar16 = **(int **)(*(long *)(pcVar31 + 0x20) + 0x20);
                goto LAB_0046aa92;
              }
              lVar21 = *plVar25;
              plVar26 = (long *)sqlite3BinaryCompareCollSeq(param_1,pcVar31,lVar21);
              sVar2 = *(short *)(lVar21 + 0x30);
              lVar21 = 0;
              do {
                iVar16 = (int)lVar21;
                if (*(short *)(puVar34[1] + lVar21 * 2) == sVar2) {
                  if (plVar26 != (long *)0x0) {
LAB_0046a894:
                    iVar16 = (int)lVar21;
                    lVar23 = 0;
                    do {
                      bVar35 = *(byte *)(*plVar26 + lVar23);
                      bVar12 = *(byte *)(*(long *)(puVar34[8] + lVar21 * 8) + lVar23);
                      if (bVar35 == bVar12) {
                        if (bVar35 == 0) break;
                      }
                      else if (sqlite3UpperToLower[bVar35] != sqlite3UpperToLower[bVar12])
                      goto LAB_0046aa50;
                      lVar23 = lVar23 + 1;
                    } while( true );
                  }
                  goto LAB_0046a8ca;
                }
LAB_0046aa6f:
                lVar21 = lVar21 + 1;
              } while (lVar21 != lVar38);
LAB_0046aa7c:
              iVar16 = iVar16 + 1;
LAB_0046a8ca:
              if ((iVar16 == iVar15) ||
                 (uVar37 = 1L << ((byte)iVar16 & 0x3f), (uVar37 & uVar30) != 0)) break;
              uVar30 = uVar30 | uVar37;
              if (param_5 != (undefined4 *)0x0) {
                param_5[lVar36] = iVar16;
              }
              lVar36 = lVar36 + 1;
              plVar25 = plVar25 + 3;
            } while (lVar36 != lVar38);
            if ((1L << ((byte)iVar15 & 0x3f)) - 1U != uVar30) goto LAB_0046a750;
          }
          iVar16 = (int)local_c8[0x13];
          if (iVar16 < *(int *)((long)local_c8 + 0x9c)) {
            *(int *)(local_c8 + 0x13) = iVar16 + 1;
            lVar38 = (long)iVar16;
            lVar36 = local_c8[0x12];
            *(undefined8 *)(lVar36 + lVar38 * 0x18) = 0x11;
            *(undefined8 *)(lVar36 + 8 + lVar38 * 0x18) = 0;
            *(undefined8 *)(lVar36 + 0x10 + lVar38 * 0x18) = 0;
          }
          else {
            iVar16 = growOp3(local_c8,0x11,0,0,0);
          }
          sqlite3VdbeExplain(param_1,0,"USING INDEX %s FOR IN-OPERATOR",*puVar34);
          sqlite3VdbeAddOp3(local_c8,100,iVar4,*(undefined4 *)(puVar34 + 0xb),iVar29);
          sqlite3VdbeSetP4KeyInfo(param_1,puVar34);
          iVar29 = *(byte *)puVar34[7] + 3;
          if (param_4 != (int *)0x0) {
            iVar18 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar18;
            *param_4 = iVar18;
            if (iVar15 == 1) {
              sqlite3SetHasNullFlag(local_c8,iVar4);
            }
          }
          if (iVar16 < 0) {
            iVar16 = (int)local_c8[0x13] + -1;
          }
          puVar28 = &dummy_68;
          if (*(char *)(*local_c8 + 99) == '\0') {
            puVar28 = (undefined1 *)(local_c8[0x12] + (long)iVar16 * 0x18);
          }
          *(int *)(puVar28 + 8) = (int)local_c8[0x13];
          if (((param_5 == (undefined4 *)0x0) || (iVar29 == 3)) || (iVar29 == 4)) goto LAB_00469ad0;
          goto LAB_00469c65;
        }
LAB_0046a750:
        puVar34 = (undefined8 *)puVar34[5];
      } while (puVar34 != (undefined8 *)0x0);
    }
  }
LAB_00469910:
  if (param_3 != 3) {
    uVar6 = (undefined4)param_1[0x17];
    iVar15 = 0;
    *(undefined4 *)(param_1 + 0x17) = 0;
LAB_0046996c:
    plVar25 = (long *)param_1[2];
    uVar19 = *(uint *)(param_2 + 4);
    iVar16 = (int)plVar25[0x13];
    iVar29 = *(int *)((long)plVar25 + 0x9c);
    if (((uVar19 & 0x20) == 0) && ((int)param_1[8] == 0)) {
      if ((uVar19 & 0x2000000) == 0) {
        *(uint *)(param_2 + 4) = uVar19 | 0x2000000;
        iVar18 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar18;
        *(int *)(param_2 + 0x44) = iVar18;
        if (iVar16 < iVar29) {
          lVar36 = plVar25[0x12];
          lVar38 = (long)iVar16;
          iVar16 = iVar16 + 1;
          *(int *)(plVar25 + 0x13) = iVar16;
          *(int *)(lVar36 + 8 + lVar38 * 0x18) = iVar18;
          *(undefined4 *)(lVar36 + 0xc + lVar38 * 0x18) = 0;
          *(undefined8 *)(lVar36 + 0x10 + lVar38 * 0x18) = 0;
          *(undefined8 *)(lVar36 + lVar38 * 0x18) = 0x46;
          iVar18 = iVar16;
        }
        else {
          iVar16 = growOp3(plVar25,0x46,0,iVar18,0);
          iVar18 = (int)plVar25[0x13];
          iVar29 = *(int *)((long)plVar25 + 0x9c);
          iVar16 = iVar16 + 1;
        }
        lVar36 = (long)iVar18;
        *(int *)(param_2 + 0x40) = iVar16;
        if (iVar18 < iVar29) {
          lVar21 = (long)iVar18;
          iVar16 = iVar18 + 1;
          lVar38 = plVar25[0x12];
          *(int *)(plVar25 + 0x13) = iVar16;
          *(undefined8 *)(lVar38 + lVar21 * 0x18) = 0x11;
          *(undefined8 *)(lVar38 + 8 + lVar21 * 0x18) = 0;
          *(undefined8 *)(lVar38 + 0x10 + lVar21 * 0x18) = 0;
        }
        else {
          iVar18 = growOp3(plVar25,0x11,0,0,0);
          iVar16 = (int)plVar25[0x13];
          iVar29 = *(int *)((long)plVar25 + 0x9c);
          lVar36 = (long)iVar18;
        }
        goto LAB_00469b13;
      }
      if (iVar16 < iVar29) {
        *(int *)(plVar25 + 0x13) = iVar16 + 1;
        lVar38 = (long)iVar16;
        lVar36 = plVar25[0x12];
        *(undefined8 *)(lVar36 + lVar38 * 0x18) = 0x11;
        *(undefined8 *)(lVar36 + 8 + lVar38 * 0x18) = 0;
        *(undefined8 *)(lVar36 + 0x10 + lVar38 * 0x18) = 0;
      }
      else {
        iVar16 = growOp3(plVar25,0x11,0,0,0);
        uVar19 = *(uint *)(param_2 + 4);
      }
      if ((uVar19 & 0x800) != 0) {
        sqlite3VdbeExplain(param_1,0,"REUSE LIST SUBQUERY %d",
                           *(undefined4 *)(*(long *)(param_2 + 0x20) + 0x10));
      }
      sqlite3VdbeAddOp3(plVar25,0xc,*(undefined4 *)(param_2 + 0x44),*(undefined4 *)(param_2 + 0x40),
                        0);
      sqlite3VdbeAddOp3(plVar25,0x70,iVar4,*(undefined4 *)(param_2 + 0x2c),0);
      if (iVar16 < 0) {
        iVar16 = (int)plVar25[0x13] + -1;
      }
      puVar28 = &dummy_68;
      if (*(char *)(*plVar25 + 99) == '\0') {
        puVar28 = (undefined1 *)(plVar25[0x12] + (long)iVar16 * 0x18);
      }
      *(int *)(puVar28 + 8) = (int)plVar25[0x13];
    }
    else {
      lVar36 = 0;
LAB_00469b13:
      pcVar31 = *(char **)(param_2 + 0x10);
      cVar11 = *pcVar31;
      if (cVar11 == -0x51) {
        cVar11 = pcVar31[2];
      }
      if (cVar11 == -0x50) {
        uVar30 = (ulong)**(int **)(pcVar31 + 0x20);
        *(int *)(param_2 + 0x2c) = iVar4;
        if (iVar16 < iVar29) goto LAB_00469b59;
LAB_0046a23b:
        iVar16 = growOp3(plVar25,0x73,iVar4,uVar30 & 0xffffffff,0);
      }
      else {
        uVar30 = 1;
        if (cVar11 == -0x77) {
          uVar30 = (ulong)**(int **)(*(long *)(pcVar31 + 0x20) + 0x20);
        }
        *(int *)(param_2 + 0x2c) = iVar4;
        if (iVar29 <= iVar16) goto LAB_0046a23b;
LAB_00469b59:
        *(int *)(plVar25 + 0x13) = iVar16 + 1;
        lVar21 = (long)iVar16;
        lVar38 = plVar25[0x12];
        *(undefined4 *)(lVar38 + 0xc + lVar21 * 0x18) = 0;
        *(undefined8 *)(lVar38 + 0x10 + lVar21 * 0x18) = 0;
        *(undefined4 *)(lVar38 + lVar21 * 0x18) = 0x73;
        *(ulong *)(lVar38 + 4 + lVar21 * 0x18) = CONCAT44((int)uVar30,iVar4);
      }
      piVar22 = (int *)sqlite3KeyInfoAlloc(*param_1,uVar30 & 0xffffffff,1);
      piVar7 = *(int **)(param_2 + 0x20);
      if ((*(byte *)(param_2 + 5) & 8) == 0) {
        if (piVar7 == (int *)0x0) goto LAB_00469c17;
        cVar11 = sqlite3ExprAffinity(pcVar31);
        local_79 = 'A';
        if (('@' < cVar11) && (local_79 = 'C', cVar11 != 'E')) {
          local_79 = cVar11;
        }
        if (piVar22 != (int *)0x0) {
          uVar24 = sqlite3ExprCollSeq(param_1,*(undefined8 *)(param_2 + 0x10));
          *(undefined8 *)(piVar22 + 8) = uVar24;
        }
        cVar11 = *(char *)((long)param_1 + 0x1f);
        if (cVar11 == '\0') {
          iVar29 = (int)param_1[7] + 1;
          iVar18 = iVar29;
LAB_0046a33b:
          iVar18 = iVar18 + 1;
          *(int *)(param_1 + 7) = iVar18;
        }
        else {
          bVar35 = cVar11 - 1;
          *(byte *)((long)param_1 + 0x1f) = bVar35;
          iVar29 = *(int *)((long)param_1 + (ulong)bVar35 * 4 + 200);
          if (bVar35 == 0) {
            iVar18 = (int)param_1[7];
            goto LAB_0046a33b;
          }
          *(byte *)((long)param_1 + 0x1f) = cVar11 - 2U;
          iVar18 = *(int *)((long)param_1 + (ulong)(byte)(cVar11 - 2U) * 4 + 200);
        }
        iVar5 = *piVar7;
        if (0 < iVar5) {
          plVar26 = (long *)(piVar7 + 2);
          do {
            lVar38 = *plVar26;
            if ((int)lVar36 == 0) {
LAB_00469df0:
              lVar36 = 0;
            }
            else {
              local_50 = 0;
              local_54 = 1;
              local_70 = exprNodeIsConstant;
              pcStack_68 = sqlite3SelectWalkFail;
              if ((lVar38 != 0) && (walkExpr(local_78,lVar38), local_54 == 0)) {
                if (*(char *)(*plVar25 + 99) == '\0') {
                  puVar1 = (undefined2 *)(plVar25[0x12] + lVar36 * 0x18);
                  freeP4(*plVar25,(int)*(char *)((long)puVar1 + 1),*(undefined8 *)(puVar1 + 8));
                  *(undefined8 *)(puVar1 + 8) = 0;
                  *puVar1 = 0xb3;
                }
                *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfdffffff;
                goto LAB_00469df0;
              }
            }
            if (param_1[2] != 0) {
              sqlite3ExprCode_part_0(param_1,lVar38,iVar29);
            }
            iVar17 = (int)plVar25[0x13];
            if (iVar17 < *(int *)((long)plVar25 + 0x9c)) {
              *(int *)(plVar25 + 0x13) = iVar17 + 1;
              lVar21 = (long)iVar17;
              lVar38 = plVar25[0x12];
              *(int *)(lVar38 + 4 + lVar21 * 0x18) = iVar29;
              *(undefined4 *)(lVar38 + 8 + lVar21 * 0x18) = 1;
              *(int *)(lVar38 + 0xc + lVar21 * 0x18) = iVar18;
              *(undefined8 *)(lVar38 + 0x10 + lVar21 * 0x18) = 0;
              *(undefined4 *)(lVar38 + lVar21 * 0x18) = 0x5f;
            }
            else {
              iVar17 = growOp3(plVar25,0x5f,iVar29,1,iVar18);
            }
            if (*(char *)(*plVar25 + 99) == '\0') {
              if (iVar17 < 0) {
                iVar17 = (int)plVar25[0x13] + -1;
              }
              vdbeChangeP4Full(plVar25,plVar25[0x12] + (long)iVar17 * 0x18,&local_79,1);
            }
            iVar17 = (int)plVar25[0x13];
            if (iVar17 < *(int *)((long)plVar25 + 0x9c)) {
              *(int *)(plVar25 + 0x13) = iVar17 + 1;
              lVar21 = (long)iVar17;
              lVar38 = plVar25[0x12];
              *(ulong *)(lVar38 + 4 + lVar21 * 0x18) = CONCAT44(iVar18,iVar4);
              *(int *)(lVar38 + 0xc + lVar21 * 0x18) = iVar29;
              *(undefined8 *)(lVar38 + 0x10 + lVar21 * 0x18) = 0;
              *(undefined4 *)(lVar38 + lVar21 * 0x18) = 0x88;
            }
            else {
              iVar17 = growOp3(plVar25,0x88,iVar4,iVar18,iVar29);
            }
            if (*(char *)(*plVar25 + 99) == '\0') {
              lVar38 = plVar25[0x12];
              *(undefined1 *)(lVar38 + 1 + (long)iVar17 * 0x18) = 0xfd;
              *(undefined4 *)(lVar38 + 0x10 + (long)iVar17 * 0x18) = 1;
            }
            plVar26 = plVar26 + 3;
          } while ((long *)(piVar7 + (ulong)(iVar5 - 1) * 6 + 8) != plVar26);
        }
        if (iVar29 != 0) {
          bVar35 = *(byte *)((long)param_1 + 0x1f);
          if (7 < bVar35) goto LAB_00469c17;
          *(byte *)((long)param_1 + 0x1f) = bVar35 + 1;
          *(int *)((long)param_1 + (ulong)bVar35 * 4 + 200) = iVar29;
        }
        if (iVar18 != 0) {
          bVar35 = *(byte *)((long)param_1 + 0x1f);
          if (bVar35 < 8) {
            *(byte *)((long)param_1 + 0x1f) = bVar35 + 1;
            *(int *)((long)param_1 + (ulong)bVar35 * 4 + 200) = iVar18;
          }
        }
LAB_00469c17:
        iVar29 = (int)lVar36;
        if (piVar22 != (int *)0x0) goto LAB_00469c1f;
      }
      else {
        piVar39 = *(int **)(piVar7 + 8);
        iVar29 = (int)lVar36;
        pcVar27 = "CORRELATED ";
        if (iVar29 != 0) {
          pcVar27 = "";
        }
        sqlite3VdbeExplain(param_1,1,"%sLIST SUBQUERY %d",pcVar27,piVar7[4]);
        if (*piVar39 != (int)uVar30) goto LAB_00469c17;
        local_78[0] = 0xb;
        local_70 = (code *)0x0;
        pcStack_68 = (code *)((ulong)pcStack_68 & 0xffffffff00000000);
        local_74 = iVar4;
        lVar21 = exprINAffinity_isra_0(*param_1,param_2);
        lVar38 = *param_1;
        piVar7[2] = 0;
        lVar23 = sqlite3SelectDup(lVar38,piVar7,0);
        lVar38 = *param_1;
        if (*(char *)(lVar38 + 99) != '\0') {
          if (lVar23 == 0) {
            if (lVar21 != 0) {
              sqlite3DbFreeNN(lVar38,lVar21);
            }
          }
          else {
            clearSelect(lVar38,lVar23,1);
            if (lVar21 != 0) {
              sqlite3DbFreeNN(*param_1);
            }
          }
LAB_0046a2fe:
          if ((piVar22 != (int *)0x0) &&
             (iVar29 = *piVar22, *piVar22 = iVar29 + -1, iVar29 + -1 == 0)) {
            sqlite3DbFreeNN(*(undefined8 *)(piVar22 + 4),piVar22);
          }
          goto LAB_00469c3d;
        }
        local_60 = lVar21;
        iVar18 = sqlite3Select(param_1,lVar23,local_78);
        lVar21 = local_60;
        lVar38 = *param_1;
        if (lVar23 != 0) {
          clearSelect(lVar38,lVar23,1);
          lVar38 = *param_1;
        }
        if (lVar21 != 0) {
          sqlite3DbFreeNN(lVar38,lVar21);
        }
        if (iVar18 != 0) goto LAB_0046a2fe;
        if ((int)uVar30 < 1) goto LAB_00469c17;
        uVar37 = 0;
        piVar39 = piVar39 + 2;
        do {
          cVar11 = *pcVar31;
          cVar13 = cVar11;
          if (cVar11 == -0x51) {
            cVar13 = pcVar31[2];
          }
          pcVar27 = pcVar31;
          if (cVar13 == -0x50) {
            iVar18 = **(int **)(pcVar31 + 0x20);
LAB_0046a45c:
            if (1 < iVar18) {
              if ((pcVar31[2] == -0x77) || (cVar11 == -0x77)) {
                pcVar27 = *(char **)(*(long *)(*(long *)(pcVar31 + 0x20) + 0x20) +
                                     (long)(int)uVar37 * 0x18 + 8);
              }
              else {
                pcVar27 = *(char **)(*(long *)(pcVar31 + 0x20) + 8 + (long)(int)uVar37 * 0x18);
              }
            }
          }
          else if (cVar13 == -0x77) {
            iVar18 = **(int **)(*(long *)(pcVar31 + 0x20) + 0x20);
            goto LAB_0046a45c;
          }
          uVar24 = *(undefined8 *)piVar39;
          piVar39 = piVar39 + 6;
          uVar24 = sqlite3BinaryCompareCollSeq(param_1,pcVar27,uVar24);
          *(undefined8 *)(piVar22 + uVar37 * 2 + 8) = uVar24;
          uVar37 = uVar37 + 1;
        } while (uVar37 != uVar30);
LAB_00469c1f:
        sqlite3VdbeChangeP4(plVar25,iVar16,piVar22,0xfffffff7);
      }
      if (iVar29 != 0) {
        if (iVar29 < 0) {
          iVar29 = (int)plVar25[0x13] + -1;
        }
        puVar28 = &dummy_68;
        if (*(char *)(*plVar25 + 99) == '\0') {
          puVar28 = (undefined1 *)(plVar25[0x12] + (long)iVar29 * 0x18);
        }
        *(int *)(puVar28 + 8) = (int)plVar25[0x13];
        sqlite3VdbeAddOp3(plVar25,0x42,*(undefined4 *)(param_2 + 0x44),0,0);
        iVar29 = (int)plVar25[0x13] + -1;
        iVar16 = *(int *)(param_2 + 0x40) + -1;
        if (iVar16 < 0) {
          iVar16 = iVar29;
        }
        if (*(char *)(*plVar25 + 99) == '\0') {
          *(int *)(plVar25[0x12] + (long)iVar16 * 0x18 + 4) = iVar29;
          *(undefined1 *)((long)param_1 + 0x1f) = 0;
          *(undefined4 *)(param_1 + 5) = 0;
        }
        else {
          DAT_004db504 = iVar29;
          *(undefined1 *)((long)param_1 + 0x1f) = 0;
          *(undefined4 *)(param_1 + 5) = 0;
        }
      }
    }
LAB_00469c3d:
    if (iVar15 != 0) {
      sqlite3SetHasNullFlag(local_c8,iVar4,iVar15);
    }
    iVar29 = 2;
    *(undefined4 *)(param_1 + 0x17) = uVar6;
    goto joined_r0x00469c5f;
  }
  if ((*(byte *)(param_2 + 5) & 8) != 0) {
LAB_00469946:
    uVar6 = (undefined4)param_1[0x17];
    if (param_4 == (int *)0x0) {
      iVar15 = 0;
    }
    else {
      iVar15 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar15;
      *param_4 = iVar15;
    }
    goto LAB_0046996c;
  }
  pcVar31 = *(char **)(param_2 + 0x10);
  *(undefined8 *)(param_2 + 0x10) = 0;
  local_54 = 1;
  local_50 = 0;
  local_70 = exprNodeIsConstant;
  pcStack_68 = sqlite3SelectWalkFail;
  walkExpr(local_78,param_2);
  *(char **)(param_2 + 0x10) = pcVar31;
  if ((local_54 != 0) && (2 < **(int **)(param_2 + 0x20))) goto LAB_00469946;
  iVar29 = 5;
  if (param_5 == (undefined4 *)0x0) goto LAB_00469ad0;
  goto LAB_00469c6d;
LAB_0046aa50:
  lVar21 = lVar21 + 1;
  if (lVar21 == lVar38) goto LAB_0046aa7c;
  iVar16 = (int)lVar21;
  if (sVar2 != *(short *)(puVar34[1] + lVar21 * 2)) goto LAB_0046aa6f;
  goto LAB_0046a894;
}

