
____u8 fkActionTrigger(long *param_1,long param_2,long *param_3,long param_4)

{
  long *plVar1;
  byte bVar2;
  uint uVar3;
  char cVar4;
  ushort uVar5;
  long lVar6;
  bool bVar7;
  int iVar8;
  usize uVar9;
  c_char *s;
  usize uVar10;
  undefined8 *puVar11;
  undefined8 *puVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  u8 uVar15;
  usize uVar16;
  ulong uVar17;
  short *psVar18;
  long lVar19;
  int *piVar20;
  ulong uVar21;
  byte bVar22;
  ____u8 puVar23;
  int *piVar24;
  ____u8 puVar25;
  long lVar26;
  long lVar27;
  c_char *pcVar28;
  long lVar29;
  long lVar30;
  undefined8 *local_b8;
  long local_90;
  undefined8 *local_70;
  long lStack_68;
  
  bVar7 = param_4 != 0;
  lVar27 = *param_1;
  plVar1 = param_3;
  if (bVar7) {
    plVar1 = (long *)((long)param_3 + 1);
  }
  cVar4 = *(char *)((long)plVar1 + 0x2d);
  if ((cVar4 == '\a') && ((*(byte *)(lVar27 + 0x32) >> 3 & 1) != 0)) {
    return (____u8)0x0;
  }
  puVar23 = (____u8)param_3[(ulong)bVar7 + 6];
  if (cVar4 == '\0') {
    return puVar23;
  }
  if (puVar23 != (____u8)0x0) {
    return puVar23;
  }
  local_70 = (undefined8 *)0x0;
  lStack_68 = 0;
  iVar8 = sqlite3FkLocateIndex(param_1,param_2,param_3,&lStack_68,&local_70);
  if (iVar8 != 0) {
    return (____u8)0x0;
  }
  if ((int)param_3[5] < 1) {
    local_90 = 0;
    piVar24 = (int *)0x0;
    local_b8 = (undefined8 *)0x0;
  }
  else {
    lVar29 = 0;
    lVar26 = 0;
    lVar30 = 0;
    piVar24 = (int *)0x0;
    local_b8 = (undefined8 *)0x0;
    local_90 = 0;
    do {
      plVar1 = param_3 + 8;
      if (local_70 != (undefined8 *)0x0) {
        plVar1 = (long *)((long)local_70 + lVar26);
      }
      psVar18 = (short *)(param_2 + 0x34);
      if (lStack_68 != 0) {
        psVar18 = (short *)(*(long *)(lStack_68 + 8) + lVar29);
      }
      lVar6 = *plVar1;
      pcVar28 = *(c_char **)(*(long *)(param_2 + 8) + (long)*psVar18 * 0x10);
      if (pcVar28 == (c_char *)0x0) {
        uVar9 = 0;
      }
      else {
        uVar9 = strlen(pcVar28);
        uVar9 = uVar9 & 0x3fffffff;
      }
      s = *(c_char **)(*(long *)(*param_3 + 8) + (long)(int)lVar6 * 0x10);
      if (s == (c_char *)0x0) {
        uVar10 = 0;
      }
      else {
        uVar10 = strlen(s);
        uVar10 = uVar10 & 0x3fffffff;
      }
      puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,0x4c);
      if (puVar11 != (undefined8 *)0x0) {
        puVar11[8] = 0;
        puVar11[1] = 0;
        *puVar11 = 0;
        puVar11[3] = 0;
        puVar11[2] = 0;
        *(undefined1 *)puVar11 = 0x3b;
        puVar11[5] = 0;
        puVar11[4] = 0;
        puVar11[7] = 0;
        puVar11[6] = 0;
        *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
        *(undefined4 *)(puVar11 + 9) = 0x646c6f;
        puVar11[1] = puVar11 + 9;
        *(undefined4 *)(puVar11 + 5) = 1;
      }
      puVar12 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,uVar9 + 0x49);
      if (puVar12 != (undefined8 *)0x0) {
        puVar12[8] = 0;
        puVar12[1] = 0;
        *puVar12 = 0;
        puVar12[3] = 0;
        puVar12[2] = 0;
        *(undefined1 *)puVar12 = 0x3b;
        puVar12[5] = 0;
        puVar12[4] = 0;
        puVar12[7] = 0;
        puVar12[6] = 0;
        *(undefined2 *)((long)puVar12 + 0x32) = 0xffff;
        puVar12[1] = puVar12 + 9;
        if (uVar9 == 0) {
          uVar16 = 0;
        }
        else {
          memcpyFast((____u8)(puVar12 + 9),pcVar28,uVar9);
          uVar16 = uVar9;
        }
        *(undefined1 *)((long)(puVar12 + 9) + uVar16) = 0;
        *(undefined4 *)(puVar12 + 5) = 1;
      }
      uVar13 = sqlite3PExpr(param_1,0x8c,puVar11,puVar12);
      puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,uVar10 + 0x49);
      if (puVar11 != (undefined8 *)0x0) {
        puVar11[8] = 0;
        puVar11[1] = 0;
        *puVar11 = 0;
        puVar11[3] = 0;
        puVar11[2] = 0;
        *(undefined1 *)puVar11 = 0x3b;
        puVar11[5] = 0;
        puVar11[4] = 0;
        puVar11[7] = 0;
        puVar11[6] = 0;
        *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
        puVar11[1] = puVar11 + 9;
        if (uVar10 != 0) {
          memcpyFast((____u8)(puVar11 + 9),s,uVar10);
        }
        *(undefined1 *)((long)puVar11 + uVar10 + 0x48) = 0;
        *(undefined4 *)(puVar11 + 5) = 1;
      }
      uVar13 = sqlite3PExpr(param_1,0x35,uVar13,puVar11);
      local_90 = sqlite3ExprAnd(param_1,local_90,uVar13);
      if (param_4 != 0) {
        puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,0x4c);
        if (puVar11 != (undefined8 *)0x0) {
          puVar11[8] = 0;
          puVar11[1] = 0;
          *puVar11 = 0;
          puVar11[3] = 0;
          puVar11[2] = 0;
          *(undefined1 *)puVar11 = 0x3b;
          puVar11[5] = 0;
          puVar11[4] = 0;
          puVar11[7] = 0;
          puVar11[6] = 0;
          *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
          *(undefined4 *)(puVar11 + 9) = 0x646c6f;
          puVar11[1] = puVar11 + 9;
          *(undefined4 *)(puVar11 + 5) = 1;
        }
        puVar12 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,uVar9 + 0x49);
        if (puVar12 != (undefined8 *)0x0) {
          puVar12[8] = 0;
          puVar12[1] = 0;
          *puVar12 = 0;
          puVar12[3] = 0;
          puVar12[2] = 0;
          *(undefined1 *)puVar12 = 0x3b;
          puVar12[5] = 0;
          puVar12[4] = 0;
          puVar12[7] = 0;
          puVar12[6] = 0;
          *(undefined2 *)((long)puVar12 + 0x32) = 0xffff;
          puVar12[1] = puVar12 + 9;
          if (uVar9 == 0) {
            uVar16 = 0;
          }
          else {
            memcpyFast((____u8)(puVar12 + 9),pcVar28,uVar9);
            uVar16 = uVar9;
          }
          *(undefined1 *)((long)(puVar12 + 9) + uVar16) = 0;
          *(undefined4 *)(puVar12 + 5) = 1;
        }
        uVar13 = sqlite3PExpr(param_1,0x8c,puVar11,puVar12);
        puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,0x4c);
        if (puVar11 != (undefined8 *)0x0) {
          puVar11[8] = 0;
          puVar11[1] = 0;
          *puVar11 = 0;
          puVar11[3] = 0;
          puVar11[2] = 0;
          *(undefined1 *)puVar11 = 0x3b;
          puVar11[5] = 0;
          puVar11[4] = 0;
          puVar11[7] = 0;
          puVar11[6] = 0;
          *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
          *(undefined4 *)(puVar11 + 9) = 0x77656e;
          puVar11[1] = puVar11 + 9;
          *(undefined4 *)(puVar11 + 5) = 1;
        }
        puVar12 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,uVar9 + 0x49);
        if (puVar12 != (undefined8 *)0x0) {
          puVar12[8] = 0;
          puVar12[1] = 0;
          *puVar12 = 0;
          puVar12[3] = 0;
          puVar12[2] = 0;
          *(undefined1 *)puVar12 = 0x3b;
          puVar12[5] = 0;
          puVar12[4] = 0;
          puVar12[7] = 0;
          puVar12[6] = 0;
          *(undefined2 *)((long)puVar12 + 0x32) = 0xffff;
          puVar12[1] = puVar12 + 9;
          if (uVar9 == 0) {
            uVar16 = 0;
          }
          else {
            memcpyFast((____u8)(puVar12 + 9),pcVar28,uVar9);
            uVar16 = uVar9;
          }
          *(undefined1 *)((long)(puVar12 + 9) + uVar16) = 0;
          *(undefined4 *)(puVar12 + 5) = 1;
        }
        uVar14 = sqlite3PExpr(param_1,0x8c,puVar11,puVar12);
        uVar13 = sqlite3PExpr(param_1,0x2d,uVar13,uVar14);
        local_b8 = (undefined8 *)sqlite3ExprAnd(param_1,local_b8,uVar13);
      }
      if (!(param_4 == 0 && cVar4 == '\n' || cVar4 == '\a')) {
        if (cVar4 == '\t') {
          lVar19 = *param_3;
          lVar6 = *(long *)(lVar19 + 8) + (long)(int)lVar6 * 0x10;
          if ((*(ushort *)(lVar6 + 0xe) & 0x60) != 0) {
LAB_010dceb4:
            puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,0x48);
            if (puVar11 != (undefined8 *)0x0) {
              puVar11[8] = 0;
              puVar11[1] = 0;
              *puVar11 = 0;
              puVar11[3] = 0;
              puVar11[2] = 0;
              *(undefined1 *)puVar11 = 0x78;
              puVar11[5] = 0;
              puVar11[4] = 0;
              puVar11[7] = 0;
              puVar11[6] = 0;
              *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
              *(undefined4 *)(puVar11 + 5) = 1;
            }
            goto joined_r0x010dcef4;
          }
          uVar5 = *(ushort *)(lVar6 + 0xc);
          if ((((uVar5 == 0) || (*(char *)(lVar19 + 0x3f) != '\0')) ||
              (piVar20 = *(int **)(lVar19 + 0x50), piVar20 == (int *)0x0)) ||
             ((*piVar20 < (int)(uint)uVar5 || (*(long *)(piVar20 + (ulong)uVar5 * 6 + -4) == 0))))
          goto LAB_010dceb4;
          puVar11 = (undefined8 *)exprDup(lVar27,*(long *)(piVar20 + (ulong)uVar5 * 6 + -4),0,0);
          if (piVar24 == (int *)0x0) goto LAB_010dcfcc;
LAB_010dcf40:
          iVar8 = *piVar24;
          if (piVar24[1] <= iVar8) {
            piVar24 = (int *)sqlite3ExprListAppendGrow(*param_1);
            goto LAB_010dcfd8;
          }
          *piVar24 = iVar8 + 1;
          (piVar24 + (long)iVar8 * 6 + 4)[0] = 0;
          (piVar24 + (long)iVar8 * 6 + 4)[1] = 0;
          (piVar24 + (long)iVar8 * 6 + 6)[0] = 0;
          (piVar24 + (long)iVar8 * 6 + 6)[1] = 0;
          *(undefined8 **)(piVar24 + (long)iVar8 * 6 + 2) = puVar11;
        }
        else {
          if (cVar4 == '\n') {
            puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,0x4c);
            if (puVar11 != (undefined8 *)0x0) {
              puVar11[8] = 0;
              puVar11[1] = 0;
              *puVar11 = 0;
              puVar11[3] = 0;
              puVar11[2] = 0;
              *(undefined1 *)puVar11 = 0x3b;
              puVar11[5] = 0;
              puVar11[4] = 0;
              puVar11[7] = 0;
              puVar11[6] = 0;
              *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
              *(undefined4 *)(puVar11 + 9) = 0x77656e;
              puVar11[1] = puVar11 + 9;
              *(undefined4 *)(puVar11 + 5) = 1;
            }
            puVar12 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,uVar9 + 0x49);
            if (puVar12 != (undefined8 *)0x0) {
              puVar12[8] = 0;
              puVar12[1] = 0;
              *puVar12 = 0;
              puVar12[3] = 0;
              puVar12[2] = 0;
              *(undefined1 *)puVar12 = 0x3b;
              puVar12[5] = 0;
              puVar12[4] = 0;
              puVar12[7] = 0;
              puVar12[6] = 0;
              *(undefined2 *)((long)puVar12 + 0x32) = 0xffff;
              puVar12[1] = puVar12 + 9;
              if (uVar9 != 0) {
                memcpyFast((____u8)(puVar12 + 9),pcVar28,uVar9);
              }
              *(undefined1 *)((long)(puVar12 + 9) + uVar9) = 0;
              *(undefined4 *)(puVar12 + 5) = 1;
            }
            puVar11 = (undefined8 *)sqlite3PExpr(param_1,0x8c,puVar11,puVar12);
          }
          else {
            puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,0x48);
            if (puVar11 != (undefined8 *)0x0) {
              puVar11[8] = 0;
              puVar11[1] = 0;
              *puVar11 = 0;
              puVar11[3] = 0;
              puVar11[2] = 0;
              *(undefined1 *)puVar11 = 0x78;
              puVar11[5] = 0;
              puVar11[4] = 0;
              puVar11[7] = 0;
              puVar11[6] = 0;
              *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
              *(undefined4 *)(puVar11 + 5) = 1;
            }
          }
joined_r0x010dcef4:
          if (piVar24 != (int *)0x0) goto LAB_010dcf40;
LAB_010dcfcc:
          piVar24 = (int *)sqlite3ExprListAppendNew(*param_1,puVar11);
LAB_010dcfd8:
          if (piVar24 == (int *)0x0) {
            piVar24 = (int *)0x0;
            goto LAB_010dc988;
          }
        }
        iVar8 = *piVar24;
        if (s == (c_char *)0x0) {
          puVar23 = (____u8)0x0;
        }
        else {
          puVar23 = (____u8)sqlite3DbMallocRawNN(*param_1,uVar10 + 1);
          if (puVar23 != (____u8)0x0) {
            memcpyFast(puVar23,s,uVar10);
            puVar23[uVar10] = 0;
          }
        }
        *(____u8 *)(piVar24 + (long)iVar8 * 6 + -2) = puVar23;
      }
LAB_010dc988:
      lVar30 = lVar30 + 1;
      lVar26 = lVar26 + 4;
      lVar29 = lVar29 + 2;
    } while (lVar30 < (int)param_3[5]);
  }
  puVar11 = local_70;
  if (local_70 != (undefined8 *)0x0) {
    if (lVar27 == 0) {
LAB_010dd0d0:
      if (sqlite3Config != 0) {
        iVar8 = (*DAT_01118580)(local_70);
        sqlite3Stat = sqlite3Stat - iVar8;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar11);
    }
    else if (*(long *)(lVar27 + 0x2f8) == 0) {
      if (*(undefined8 **)(lVar27 + 0x1e8) <= local_70) goto LAB_010dd0d0;
      if (local_70 < *(undefined8 **)(lVar27 + 0x1d8)) {
        if (local_70 < *(undefined8 **)(lVar27 + 0x1e0)) goto LAB_010dd0d0;
        uVar13 = *(undefined8 *)(lVar27 + 0x1c0);
        *(undefined8 **)(lVar27 + 0x1c0) = local_70;
        *local_70 = uVar13;
      }
      else {
        uVar13 = *(undefined8 *)(lVar27 + 0x1d0);
        *(undefined8 **)(lVar27 + 0x1d0) = local_70;
        *local_70 = uVar13;
      }
    }
    else {
      measureAllocationSize(lVar27,local_70);
    }
  }
  pcVar28 = *(c_char **)*param_3;
  if (pcVar28 == (c_char *)0x0) {
    uVar9 = 0;
  }
  else {
    uVar9 = strlen(pcVar28);
    uVar9 = uVar9 & 0x3fffffff;
  }
  if (cVar4 != '\a') {
    lVar30 = 0;
    goto LAB_010dd2d0;
  }
  puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar27,0x66);
  if (puVar11 != (undefined8 *)0x0) {
    puVar11[8] = 0;
    *(undefined1 *)((long)puVar11 + 0x65) = 0;
    puVar11[1] = 0;
    *puVar11 = 0;
    puVar11[3] = 0;
    puVar11[2] = 0;
    *(undefined2 *)puVar11 = 0x247;
    puVar11[5] = 0;
    puVar11[4] = 0;
    puVar11[7] = 0;
    puVar11[6] = 0;
    *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
    builtin_strncpy((char *)(puVar11 + 10),"KEY cons",8);
    builtin_strncpy((char *)(puVar11 + 9),"FOREIGN ",8);
    puVar11[1] = puVar11 + 9;
    builtin_strncpy((char *)((long)puVar11 + 0x5d),"t failed",8);
    builtin_strncpy((char *)((long)puVar11 + 0x55),"onstrain",8);
    *(undefined4 *)(puVar11 + 5) = 1;
  }
  uVar13 = sqlite3ExprListAppendNew(*param_1);
  lVar30 = *param_1;
  puVar11 = (undefined8 *)sqlite3DbMallocRawNN(lVar30,0x78);
  if (puVar11 != (undefined8 *)0x0) {
    *puVar11 = 0x100000001;
    puVar11[10] = 0;
    puVar11[9] = 0;
    puVar11[2] = 0;
    puVar11[1] = 0;
    puVar11[4] = 0;
    puVar11[3] = 0;
    puVar11[6] = 0;
    puVar11[5] = 0;
    puVar11[8] = 0;
    puVar11[7] = 0;
    puVar11[0xc] = 0;
    puVar11[0xb] = 0;
    puVar11[0xe] = 0;
    puVar11[0xd] = 0;
    *(undefined4 *)(puVar11 + 9) = 0xffffffff;
    if (pcVar28 == (c_char *)0x0) {
      puVar23 = (____u8)0x0;
    }
    else {
      puVar23 = (____u8)sqlite3DbMallocRawNN(lVar30,uVar9 + 1);
      if (puVar23 != (____u8)0x0) {
        memcpyFast(puVar23,pcVar28,uVar9);
        puVar23[uVar9] = 0;
        bVar22 = *puVar23;
        if ((char)sqlite3CtypeMap[bVar22] < '\0') {
          uVar17 = 0;
          bVar2 = 0x5d;
          if (bVar22 != 0x5b) {
            bVar2 = bVar22;
          }
          uVar21 = 1;
          do {
            bVar22 = puVar23[(int)uVar21];
            if (puVar23[(int)uVar21] == bVar2) {
              uVar21 = (long)(int)uVar21 + 1;
              bVar22 = bVar2;
              if (puVar23[uVar21] != bVar2) goto code_r0x010dd284;
            }
            puVar23[uVar17] = bVar22;
            uVar17 = uVar17 + 1;
            uVar21 = (ulong)((int)uVar21 + 1);
          } while( true );
        }
      }
    }
    goto LAB_010dd298;
  }
LAB_010dd2a0:
  lVar30 = sqlite3SelectNew(param_1,uVar13,puVar11,local_90,0,0,0,0,0);
  local_90 = 0;
LAB_010dd2d0:
  *(undefined2 *)(lVar27 + 0x19c) = 0;
  *(int *)(lVar27 + 0x198) = *(int *)(lVar27 + 0x198) + 1;
  puVar23 = (____u8)sqlite3DbMallocRawNN(lVar27,uVar9 + 0xa9);
  if (puVar23 == (____u8)0x0) {
    puVar25 = (____u8)0x0;
  }
  else {
    fastMemset(puVar23,0,uVar9 + 0xa9);
    puVar25 = puVar23 + 0x48;
    *(____u8 *)(puVar23 + 0x38) = puVar25;
    *(____u8 *)(puVar23 + 0x60) = puVar23 + 0xa8;
    memcpyFast(puVar23 + 0xa8,pcVar28,uVar9);
    if (local_90 == 0) {
      uVar13 = 0;
    }
    else {
      uVar13 = exprDup(lVar27,local_90,1,0);
    }
    *(undefined8 *)(puVar23 + 0x70) = uVar13;
    uVar13 = sqlite3ExprListDup(lVar27,piVar24,1);
    *(undefined8 *)(puVar23 + 0x78) = uVar13;
    uVar13 = sqlite3SelectDup(lVar27,lVar30,1);
    *(undefined8 *)(puVar23 + 0x58) = uVar13;
    if (local_b8 == (undefined8 *)0x0) {
      local_b8 = (undefined8 *)0x0;
    }
    else {
      puVar11 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
      if (puVar11 == (undefined8 *)0x0) {
        sqlite3ExprDeleteNN(*param_1,local_b8);
        uVar13 = 0;
      }
      else {
        puVar11[8] = 0;
        puVar11[1] = 0;
        *puVar11 = 0;
        puVar11[3] = 0;
        puVar11[2] = 0;
        puVar11[5] = 0;
        puVar11[4] = 0;
        puVar11[7] = 0;
        puVar11[6] = 0;
        *(undefined1 *)puVar11 = 0x13;
        uVar3 = *(uint *)((long)local_b8 + 4);
        *(undefined2 *)((long)puVar11 + 0x32) = 0xffff;
        puVar11[2] = local_b8;
        *(uint *)((long)puVar11 + 4) = uVar3 & 0x200104;
        exprSetHeight(puVar11);
        if (*(int *)(*param_1 + 0x94) < *(int *)(puVar11 + 5)) {
          sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
        }
        uVar13 = exprDup(lVar27,puVar11,1,0);
      }
      *(undefined8 *)(puVar23 + 0x18) = uVar13;
      local_b8 = puVar11;
    }
  }
  iVar8 = *(int *)(lVar27 + 0x198) + -1;
  *(int *)(lVar27 + 0x198) = iVar8;
  if (iVar8 == 0) {
    *(undefined2 *)(lVar27 + 0x19c) = *(undefined2 *)(lVar27 + 0x19e);
  }
  else {
    *(undefined2 *)(lVar27 + 0x19c) = 0;
  }
  if (local_90 != 0) {
    sqlite3ExprDeleteNN(lVar27,local_90);
  }
  if (local_b8 != (undefined8 *)0x0) {
    sqlite3ExprDeleteNN(lVar27,local_b8);
  }
  if (piVar24 != (int *)0x0) {
    exprListDeleteNN(lVar27,piVar24);
  }
  if (lVar30 != 0) {
    clearSelect(lVar27,lVar30,1);
  }
  if (*(char *)(lVar27 + 99) == '\x01') {
    fkTriggerDelete(lVar27,puVar23);
    puVar23 = (____u8)0x0;
  }
  else {
    if (cVar4 == '\a') {
      uVar15 = 0x89;
    }
    else if ((cVar4 == '\n') && (param_4 == 0)) {
      uVar15 = 0x7f;
    }
    else {
      uVar15 = 0x80;
    }
    *puVar25 = uVar15;
    uVar13 = *(undefined8 *)(param_2 + 0x60);
    *(____u8 *)(puVar25 + 8) = puVar23;
    *(undefined8 *)(puVar23 + 0x28) = uVar13;
    *(undefined8 *)(puVar23 + 0x30) = uVar13;
    param_3[(ulong)bVar7 + 6] = (long)puVar23;
    uVar15 = 0x80;
    if (param_4 == 0) {
      uVar15 = 0x7f;
    }
    puVar23[0x10] = uVar15;
  }
  return puVar23;
code_r0x010dd284:
  puVar23[uVar17 & 0xffffffff] = 0;
LAB_010dd298:
  puVar11[2] = 0;
  puVar11[3] = puVar23;
  goto LAB_010dd2a0;
}

