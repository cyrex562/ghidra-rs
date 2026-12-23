
void sqlite3CreateForeignKey
               (long *param_1,uint *param_2,undefined8 *param_3,uint *param_4,undefined4 param_5)

{
  ____u8 puVar1;
  ____u8 puVar2;
  u8 uVar3;
  byte bVar4;
  byte bVar5;
  short sVar6;
  bool bVar7;
  bool bVar8;
  int iVar9;
  usize uVar10;
  ____u8 dest;
  usize uVar11;
  undefined8 *puVar12;
  long lVar13;
  undefined8 uVar14;
  ulong uVar15;
  u8 uVar16;
  long lVar17;
  long *plVar18;
  long lVar19;
  ulong uVar20;
  uint uVar21;
  uint *puVar22;
  long lVar23;
  ____u8 puVar24;
  ____const_u8 s;
  long lVar25;
  int *local_80;
  
  lVar25 = param_1[0x27];
  lVar23 = *param_1;
  if ((lVar25 == 0) || (*(char *)((long)param_1 + 0x10c) == '\x01')) goto LAB_0108b538;
  if (param_2 == (uint *)0x0) {
    if (0 < (short)*(ushort *)(lVar25 + 0x36)) {
      if (param_4 != (uint *)0x0) {
        if (*param_4 != 1) {
          sqlite3ErrorMsg(param_1,"foreign key on %s should reference only one column of table %T",
                          *(undefined8 *)
                           (*(long *)(lVar25 + 8) +
                           ((ulong)*(ushort *)(lVar25 + 0x36) + 0xffffffff & 0xffffffff) * 0x10),
                          param_3);
          goto LAB_0108b54c;
        }
        uVar21 = 1;
        goto LAB_0108b5e4;
      }
      uVar21 = 1;
      goto LAB_0108b660;
    }
  }
  else {
    uVar21 = *param_2;
    if (param_4 == (uint *)0x0) {
LAB_0108b660:
      bVar8 = false;
      uVar11 = (ulong)*(uint *)(param_3 + 1) + (long)(int)uVar21 * 0x10 + 0x41;
LAB_0108b678:
      local_80 = (int *)(param_3 + 1);
      if (lVar23 == 0) {
        dest = (____u8)sqlite3Malloc(uVar11);
      }
      else {
        dest = (____u8)sqlite3DbMallocRawNN(lVar23,uVar11);
      }
      if (dest != (____u8)0x0) {
        fastMemset(dest,0,uVar11);
        *(long *)dest = lVar25;
        bVar4 = *(byte *)((long)param_1 + 0x10c);
        puVar24 = dest + (long)(int)uVar21 * 0x10 + 0x40;
        puVar1 = dest + 0x40;
        *(undefined8 *)(dest + 8) = *(undefined8 *)(lVar25 + 0x48);
        *(____u8 *)(dest + 0x10) = puVar24;
        if ((3 < bVar4) || (bVar4 == 2)) {
          if (*param_1 == 0) {
            puVar12 = (undefined8 *)sqlite3Malloc(0x20);
          }
          else {
            puVar12 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x20);
          }
          if (puVar12 != (undefined8 *)0x0) {
            puVar12[2] = 0;
            puVar12[3] = 0;
            *puVar12 = puVar24;
            puVar12[1] = 0;
            uVar14 = *param_3;
            puVar12[2] = param_3[1];
            puVar12[1] = uVar14;
            lVar13 = param_1[0x31];
            param_1[0x31] = (long)puVar12;
            puVar12[3] = lVar13;
          }
        }
        memcpyFast(puVar24,(____const_u8)*param_3,(ulong)*(uint *)(param_3 + 1));
        puVar24[*(uint *)(param_3 + 1)] = 0;
        bVar4 = *puVar24;
        if ((char)sqlite3CtypeMap[bVar4] < '\0') {
          uVar20 = 0;
          uVar3 = 0x5d;
          if (bVar4 != 0x5b) {
            uVar3 = bVar4;
          }
          uVar15 = 1;
          while( true ) {
            uVar16 = puVar24[(int)uVar15];
            if ((puVar24[(int)uVar15] == uVar3) &&
               (uVar15 = (long)(int)uVar15 + 1, uVar16 = uVar3, puVar24[uVar15] != uVar3)) break;
            puVar24[uVar20] = uVar16;
            uVar20 = uVar20 + 1;
            uVar15 = (ulong)((int)uVar15 + 1);
          }
          puVar24[uVar20 & 0xffffffff] = 0;
        }
        iVar9 = *local_80;
        *(uint *)(dest + 0x28) = uVar21;
        if (param_2 == (uint *)0x0) {
          *(int *)puVar1 = *(short *)(lVar25 + 0x36) + -1;
LAB_0108b860:
          bVar7 = false;
          if (0 < (int)uVar21) {
            bVar7 = bVar8;
          }
          if (bVar7) {
            uVar20 = 0;
            puVar24 = puVar24 + (iVar9 + 1);
            do {
              s = *(____const_u8 *)(param_4 + uVar20 * 6 + 4);
              if (s == (____const_u8)0x0) {
                uVar11 = 0;
              }
              else {
                uVar11 = strlen(s);
                uVar11 = uVar11 & 0x3fffffff;
              }
              bVar4 = *(byte *)((long)param_1 + 0x10c);
              *(____u8 *)(puVar1 + uVar20 * 0x10 + 8) = puVar24;
              if (1 < bVar4) {
                for (plVar18 = (long *)param_1[0x31]; plVar18 != (long *)0x0;
                    plVar18 = (long *)plVar18[3]) {
                  if ((____const_u8)*plVar18 == s) {
                    *plVar18 = (long)puVar24;
                    break;
                  }
                }
              }
              memcpyFast(puVar24,s,uVar11);
              uVar20 = uVar20 + 1;
              puVar2 = puVar24 + uVar11;
              puVar24 = puVar2 + 1;
              *puVar2 = 0;
            } while (uVar20 != uVar21);
          }
        }
        else if (0 < (int)uVar21) {
          sVar6 = *(short *)(lVar25 + 0x36);
          uVar20 = 0;
LAB_0108b7b4:
          if (0 < sVar6) {
            lVar13 = 0;
            lVar17 = *(long *)(param_2 + uVar20 * 6 + 4);
LAB_0108b7cc:
            lVar19 = 0;
            do {
              bVar4 = *(byte *)(*(long *)(*(long *)(lVar25 + 8) + lVar13 * 0x10) + lVar19);
              bVar5 = *(byte *)(lVar17 + lVar19);
              if (bVar4 == bVar5) {
                if (bVar4 == 0) {
                  bVar4 = *(byte *)((long)param_1 + 0x10c);
                  *(int *)(puVar1 + uVar20 * 0x10) = (int)lVar13;
                  if ((bVar4 < 2) || (plVar18 = (long *)param_1[0x31], plVar18 == (long *)0x0))
                  goto LAB_0108b7a8;
                  goto LAB_0108b838;
                }
              }
              else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[bVar5]) goto LAB_0108b808;
              lVar19 = lVar19 + 1;
            } while( true );
          }
          uVar20 = 0;
LAB_0108ba00:
          sqlite3ErrorMsg(param_1,"unknown column \"%s\" in foreign key definition",
                          *(undefined8 *)(param_2 + uVar20 * 6 + 4));
          if (lVar23 != 0) goto LAB_0108ba24;
          goto LAB_0108ba60;
        }
        dest[0x2d] = (u8)param_5;
        dest[0x2c] = 0;
        dest[0x2e] = (u8)((uint)param_5 >> 8);
        puVar24 = (____u8)sqlite3HashInsert(*(long *)(lVar25 + 0x60) + 0x50,
                                            *(undefined8 *)(dest + 0x10),dest);
        if (puVar24 == dest) {
          if ((*(char *)(lVar23 + 99) == '\0') && (*(char *)(lVar23 + 100) == '\0')) {
            *(undefined1 *)(lVar23 + 99) = 1;
            if (0 < *(int *)(lVar23 + 0xdc)) {
              *(undefined4 *)(lVar23 + 400) = 1;
            }
            *(undefined2 *)(lVar23 + 0x19c) = 0;
            *(int *)(lVar23 + 0x198) = *(int *)(lVar23 + 0x198) + 1;
            if (*(long *)(lVar23 + 0x158) != 0) {
              *(undefined4 *)(*(long *)(lVar23 + 0x158) + 0x18) = 7;
            }
          }
LAB_0108ba24:
          if (*(long *)(lVar23 + 0x2f8) == 0) {
            if (dest < *(____u8 *)(lVar23 + 0x1e8)) {
              if (dest < *(____u8 *)(lVar23 + 0x1d8)) {
                if (dest < *(____u8 *)(lVar23 + 0x1e0)) goto LAB_0108ba60;
                uVar14 = *(undefined8 *)(lVar23 + 0x1c0);
                *(____u8 *)(lVar23 + 0x1c0) = dest;
                *(undefined8 *)dest = uVar14;
              }
              else {
                uVar14 = *(undefined8 *)(lVar23 + 0x1d0);
                *(____u8 *)(lVar23 + 0x1d0) = dest;
                *(undefined8 *)dest = uVar14;
              }
            }
            else {
LAB_0108ba60:
              if (sqlite3Config != 0) {
                iVar9 = (*DAT_01118580)(dest);
                sqlite3Stat = sqlite3Stat - iVar9;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(dest);
            }
          }
          else {
            measureAllocationSize(lVar23,dest);
          }
        }
        else {
          if (puVar24 != (____u8)0x0) {
            *(____u8 *)(dest + 0x18) = puVar24;
            *(____u8 *)(puVar24 + 0x20) = dest;
          }
          *(____u8 *)(lVar25 + 0x48) = dest;
        }
      }
LAB_0108b538:
      if (param_2 == (uint *)0x0) goto LAB_0108b548;
    }
    else {
      if (*param_4 == uVar21) {
LAB_0108b5e4:
        uVar20 = (ulong)*param_4;
        uVar11 = (ulong)*(uint *)(param_3 + 1) + (long)(int)uVar21 * 0x10 + 0x41;
        if ((int)*param_4 < 1) {
          bVar8 = true;
        }
        else {
          puVar22 = param_4 + 4;
          do {
            if (*(c_char **)puVar22 == (c_char *)0x0) {
              lVar13 = 1;
            }
            else {
              uVar10 = strlen(*(c_char **)puVar22);
              lVar13 = (uVar10 & 0x3fffffff) + 1;
            }
            uVar20 = uVar20 - 1;
            uVar11 = lVar13 + uVar11;
            puVar22 = puVar22 + 6;
          } while (uVar20 != 0);
          bVar8 = true;
        }
        goto LAB_0108b678;
      }
      sqlite3ErrorMsg(param_1,
                      "number of columns in foreign key does not match the number of columns in the referenced table"
                     );
    }
    exprListDeleteNN(lVar23,param_2);
  }
LAB_0108b548:
  if (param_4 == (uint *)0x0) {
    return;
  }
LAB_0108b54c:
  exprListDeleteNN(lVar23,param_4);
  return;
LAB_0108b808:
  lVar13 = lVar13 + 1;
  if (lVar13 == sVar6) {
    uVar20 = uVar20 & 0xffffffff;
    goto LAB_0108ba00;
  }
  goto LAB_0108b7cc;
  while (plVar18 = (long *)plVar18[3], plVar18 != (long *)0x0) {
LAB_0108b838:
    if (*plVar18 == lVar17) {
      *plVar18 = (long)(puVar1 + uVar20 * 0x10);
      break;
    }
  }
LAB_0108b7a8:
  uVar20 = uVar20 + 1;
  if (uVar20 == uVar21) goto LAB_0108b860;
  goto LAB_0108b7b4;
}

