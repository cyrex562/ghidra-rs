
void sqlite3Reindex(long *param_1,long *param_2,long *param_3)

{
  bool bVar1;
  uint *puVar2;
  byte bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  long lVar8;
  ____u8 dest;
  char *pcVar9;
  undefined1 *puVar10;
  ulong uVar11;
  long *plVar12;
  byte bVar13;
  long lVar14;
  long lVar15;
  byte *pbVar16;
  byte *pbVar17;
  ulong uVar18;
  long lVar19;
  int iVar20;
  ____const_u8 puVar21;
  undefined8 uVar22;
  long lVar23;
  ulong uVar24;
  long *plVar25;
  long lVar26;
  
  lVar26 = *param_1;
  if (*(char *)(lVar26 + 0xc5) == '\0') {
    uVar6 = *(uint *)(lVar26 + 0x2c);
    lVar8 = *(long *)(*(long *)(lVar26 + 0x20) + 0x18);
    *(undefined1 *)(lVar26 + 0x60) = *(undefined1 *)(lVar8 + 0x71);
    if (((*(byte *)(lVar8 + 0x72) & 1) == 0) &&
       (iVar7 = sqlite3InitOne(lVar26,0,param_1 + 1,0), iVar7 != 0)) {
LAB_0109b054:
      *(int *)(param_1 + 3) = iVar7;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      return;
    }
    uVar4 = *(uint *)(lVar26 + 0x28);
    if (1 < (int)uVar4) {
      lVar8 = (ulong)uVar4 * 0x20 + -8;
      uVar24 = (ulong)uVar4;
      do {
        if (((*(ushort *)(*(long *)(*(long *)(lVar26 + 0x20) + lVar8) + 0x72) & 1) == 0) &&
           (iVar7 = sqlite3InitOne(lVar26,(int)uVar24 + -1,param_1 + 1,0), iVar7 != 0))
        goto LAB_0109b054;
        lVar8 = lVar8 + -0x20;
        bVar1 = 2 < uVar24;
        uVar24 = uVar24 - 1;
      } while (bVar1);
    }
    if ((uVar6 & 1) == 0) {
      *(uint *)(lVar26 + 0x2c) = *(uint *)(lVar26 + 0x2c) & 0xfffffffe;
    }
    if (*(char *)(lVar26 + 0x6b) != '\0') {
      *(uint *)(lVar26 + 0x2c) = *(uint *)(lVar26 + 0x2c) | 0x10;
    }
  }
  if (param_2 == (long *)0x0) {
    lVar26 = *param_1;
    iVar7 = *(int *)(lVar26 + 0x28);
    if (iVar7 < 1) {
      return;
    }
    lVar8 = *(long *)(lVar26 + 0x20);
    iVar20 = 0;
    do {
      plVar25 = *(long **)(*(long *)(lVar8 + 0x18) + 0x10);
      if (plVar25 != (long *)0x0) {
        do {
          lVar23 = plVar25[2];
          if (*(char *)(lVar23 + 0x3f) != '\x01') {
            for (lVar14 = *(long *)(lVar23 + 0x10); lVar14 != 0; lVar14 = *(long *)(lVar14 + 0x28))
            {
              if (*(long *)(lVar23 + 0x60) == 0) {
                uVar6 = 0xffff8000;
              }
              else {
                uVar6 = 0xffffffff;
                plVar12 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
                do {
                  lVar19 = *plVar12;
                  uVar6 = uVar6 + 1;
                  plVar12 = plVar12 + 4;
                } while (lVar19 != *(long *)(lVar23 + 0x60));
              }
              uVar4 = 1 << (ulong)(uVar6 & 0x1f);
              plVar12 = param_1;
              if ((long *)param_1[0x14] != (long *)0x0) {
                plVar12 = (long *)param_1[0x14];
              }
              if (((*(uint *)((long)plVar12 + 0x74) & uVar4) == 0) &&
                 (*(uint *)((long)plVar12 + 0x74) = *(uint *)((long)plVar12 + 0x74) | uVar4,
                 uVar6 == 1)) {
                sqlite3OpenTempDatabase(plVar12);
              }
              *(uint *)(plVar12 + 0xe) = *(uint *)(plVar12 + 0xe) | uVar4;
              sqlite3RefillIndex(param_1,lVar14,0xffffffff);
            }
          }
          plVar25 = (long *)*plVar25;
        } while (plVar25 != (long *)0x0);
        iVar7 = *(int *)(lVar26 + 0x28);
      }
      iVar20 = iVar20 + 1;
      lVar8 = lVar8 + 0x20;
    } while (iVar20 < iVar7);
    return;
  }
  if ((param_3 == (long *)0x0) || (*param_3 == 0)) {
    puVar21 = (____const_u8)*param_2;
    if (puVar21 == (____const_u8)0x0) {
      return;
    }
    uVar24 = (ulong)*(uint *)(param_2 + 1);
    dest = (____u8)sqlite3DbMallocRawNN(*param_1,uVar24 + 1);
    if (dest == (____u8)0x0) {
      return;
    }
    memcpyFast(dest,puVar21,uVar24);
    dest[uVar24] = 0;
    bVar13 = *dest;
    if ((char)sqlite3CtypeMap[bVar13] < '\0') {
      uVar24 = 0;
      bVar3 = 0x5d;
      if (bVar13 != 0x5b) {
        bVar3 = bVar13;
      }
      uVar18 = 1;
      while( true ) {
        bVar13 = dest[(int)uVar18];
        if ((dest[(int)uVar18] == bVar3) &&
           (uVar18 = (long)(int)uVar18 + 1, bVar13 = bVar3, dest[uVar18] != bVar3)) break;
        dest[uVar24] = bVar13;
        uVar24 = uVar24 + 1;
        uVar18 = (ulong)((int)uVar18 + 1);
      }
      dest[uVar24 & 0xffffffff] = 0;
    }
    puVar2 = (uint *)(lVar26 + 0x260);
    if (*(long *)(lVar26 + 0x270) == 0) {
      uVar6 = *(uint *)(lVar26 + 0x264);
    }
    else {
      bVar13 = *dest;
      if (bVar13 == 0) {
        uVar6 = 0;
      }
      else {
        uVar6 = 0;
        pbVar16 = dest;
        do {
          pbVar16 = pbVar16 + 1;
          uVar24 = (ulong)bVar13;
          bVar13 = *pbVar16;
          uVar6 = (uVar6 + (byte)sqlite3UpperToLower[uVar24]) * -0x61c8864f;
        } while (bVar13 != 0);
      }
      uVar4 = *puVar2;
      uVar5 = 0;
      if (uVar4 != 0) {
        uVar5 = uVar6 / uVar4;
      }
      puVar2 = (uint *)(*(long *)(lVar26 + 0x270) + (ulong)(uVar6 - uVar5 * uVar4) * 0x10);
      uVar6 = *puVar2;
    }
    if (uVar6 != 0) {
      puVar10 = (undefined1 *)(puVar2 + 2);
LAB_0109b5f4:
      puVar10 = *(undefined1 **)puVar10;
      uVar6 = uVar6 - 1;
      pbVar16 = *(byte **)((long)puVar10 + 0x18);
      pbVar17 = dest;
      do {
        bVar13 = *pbVar16;
        if (bVar13 == *pbVar17) {
          if (bVar13 == 0) goto LAB_0109b3e4;
        }
        else if (sqlite3UpperToLower[bVar13] != sqlite3UpperToLower[*pbVar17]) goto LAB_0109b638;
        pbVar16 = pbVar16 + 1;
        pbVar17 = pbVar17 + 1;
      } while( true );
    }
    puVar10 = findElementWithHash_nullElement;
    goto LAB_0109b3e4;
  }
  goto LAB_0109af8c;
LAB_0109b638:
  if (uVar6 == 0) goto code_r0x0109b63c;
  goto LAB_0109b5f4;
LAB_0109b4e8:
  pbVar16 = pbVar16 + 1;
  pbVar17 = pbVar17 + 1;
  goto LAB_0109b4f0;
code_r0x0109b63c:
  puVar10 = findElementWithHash_nullElement;
LAB_0109b3e4:
  if ((*(long *)((long)puVar10 + 0x10) != 0) &&
     (*(long *)((long)puVar10 + 0x10) + (ulong)*(byte *)(lVar26 + 0x60) * 0x28 != 0x28)) {
    lVar8 = *param_1;
    iVar7 = *(int *)(lVar8 + 0x28);
    if (0 < iVar7) {
      iVar20 = 0;
      lVar23 = *(long *)(lVar8 + 0x20);
      do {
        plVar25 = *(long **)(*(long *)(lVar23 + 0x18) + 0x10);
        if (plVar25 != (long *)0x0) {
          do {
            lVar14 = plVar25[2];
            if (*(char *)(lVar14 + 0x3f) != '\x01') {
              for (lVar19 = *(long *)(lVar14 + 0x10); lVar19 != 0; lVar19 = *(long *)(lVar19 + 0x28)
                  ) {
                if ((ulong)*(ushort *)(lVar19 + 0x60) != 0) {
                  uVar24 = 0;
                  do {
                    if (-1 < *(short *)(*(long *)(lVar19 + 8) + uVar24 * 2)) {
                      pbVar16 = *(byte **)(*(long *)(lVar19 + 0x40) + uVar24 * 8);
                      pbVar17 = dest;
LAB_0109b4f0:
                      bVar13 = *pbVar16;
                      if (bVar13 == *pbVar17) {
                        if (bVar13 != 0) goto LAB_0109b4e8;
                        if (*(long *)(lVar14 + 0x60) == 0) {
                          uVar6 = 0xffff8000;
                        }
                        else {
                          uVar6 = 0xffffffff;
                          plVar12 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
                          do {
                            lVar15 = *plVar12;
                            uVar6 = uVar6 + 1;
                            plVar12 = plVar12 + 4;
                          } while (lVar15 != *(long *)(lVar14 + 0x60));
                        }
                        uVar4 = 1 << (ulong)(uVar6 & 0x1f);
                        plVar12 = param_1;
                        if ((long *)param_1[0x14] != (long *)0x0) {
                          plVar12 = (long *)param_1[0x14];
                        }
                        if (((*(uint *)((long)plVar12 + 0x74) & uVar4) == 0) &&
                           (*(uint *)((long)plVar12 + 0x74) =
                                 *(uint *)((long)plVar12 + 0x74) | uVar4, uVar6 == 1)) {
                          sqlite3OpenTempDatabase(plVar12);
                        }
                        *(uint *)(plVar12 + 0xe) = *(uint *)(plVar12 + 0xe) | uVar4;
                        sqlite3RefillIndex(param_1,lVar19,0xffffffff);
                        break;
                      }
                      if (sqlite3UpperToLower[bVar13] == sqlite3UpperToLower[*pbVar17])
                      goto LAB_0109b4e8;
                    }
                    uVar24 = uVar24 + 1;
                  } while (uVar24 != *(ushort *)(lVar19 + 0x60));
                }
              }
            }
            plVar25 = (long *)*plVar25;
          } while (plVar25 != (long *)0x0);
          iVar7 = *(int *)(lVar8 + 0x28);
        }
        iVar20 = iVar20 + 1;
        lVar23 = lVar23 + 0x20;
      } while (iVar20 < iVar7);
    }
    if (lVar26 == 0) goto LAB_0109b76c;
    if (*(long *)(lVar26 + 0x2f8) != 0) goto LAB_0109b724;
    if (*(____u8 *)(lVar26 + 0x1e8) <= dest) goto LAB_0109b76c;
    if (dest < *(____u8 *)(lVar26 + 0x1d8)) {
      if (dest < *(____u8 *)(lVar26 + 0x1e0)) goto LAB_0109b76c;
      uVar22 = *(undefined8 *)(lVar26 + 0x1c0);
      *(____u8 *)(lVar26 + 0x1c0) = dest;
    }
    else {
      uVar22 = *(undefined8 *)(lVar26 + 0x1d0);
      *(____u8 *)(lVar26 + 0x1d0) = dest;
    }
    goto LAB_0109b894;
  }
  if (lVar26 == 0) {
LAB_0109b6c4:
    if (sqlite3Config != 0) {
      iVar7 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar7;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(dest);
  }
  else if (*(long *)(lVar26 + 0x2f8) == 0) {
    if (*(____u8 *)(lVar26 + 0x1e8) <= dest) goto LAB_0109b6c4;
    if (dest < *(____u8 *)(lVar26 + 0x1d8)) {
      if (dest < *(____u8 *)(lVar26 + 0x1e0)) goto LAB_0109b6c4;
      uVar22 = *(undefined8 *)(lVar26 + 0x1c0);
      *(____u8 *)(lVar26 + 0x1c0) = dest;
      *(undefined8 *)dest = uVar22;
    }
    else {
      uVar22 = *(undefined8 *)(lVar26 + 0x1d0);
      *(____u8 *)(lVar26 + 0x1d0) = dest;
      *(undefined8 *)dest = uVar22;
    }
  }
  else {
    measureAllocationSize(lVar26,dest);
  }
LAB_0109af8c:
  lVar8 = *param_1;
  if ((int)param_3[1] == 0) {
    uVar24 = (ulong)*(byte *)(lVar8 + 0xc4);
    param_3 = param_2;
  }
  else {
    if (*(char *)(lVar8 + 0xc5) != '\0') {
      pcVar9 = "corrupt database";
      goto LAB_0109afa8;
    }
    uVar6 = sqlite3FindDb(lVar8,param_2);
    uVar24 = (ulong)uVar6;
    if ((int)uVar6 < 0) {
      sqlite3ErrorMsg(param_1,"unknown database %T",param_2);
      return;
    }
  }
  puVar21 = (____const_u8)*param_3;
  if (puVar21 == (____const_u8)0x0) {
    return;
  }
  uVar18 = (ulong)*(uint *)(param_3 + 1);
  dest = (____u8)sqlite3DbMallocRawNN(lVar26,uVar18 + 1);
  if (dest == (____u8)0x0) {
    return;
  }
  memcpyFast(dest,puVar21,uVar18);
  dest[uVar18] = 0;
  bVar13 = *dest;
  if ((char)sqlite3CtypeMap[bVar13] < '\0') {
    uVar18 = 0;
    bVar3 = 0x5d;
    if (bVar13 != 0x5b) {
      bVar3 = bVar13;
    }
    uVar11 = 1;
    while( true ) {
      bVar13 = dest[(int)uVar11];
      if ((dest[(int)uVar11] == bVar3) &&
         (uVar11 = (long)(int)uVar11 + 1, bVar13 = bVar3, dest[uVar11] != bVar3)) break;
      dest[uVar18] = bVar13;
      uVar18 = uVar18 + 1;
      uVar11 = (ulong)((int)uVar11 + 1);
    }
    dest[uVar18 & 0xffffffff] = 0;
  }
  uVar22 = *(undefined8 *)(*(long *)(lVar26 + 0x20) + uVar24 * 0x20);
  lVar8 = sqlite3FindTable(lVar26,dest,uVar22);
  if (lVar8 != 0) {
    if ((*(char *)(lVar8 + 0x3f) != '\x01') && (lVar23 = *(long *)(lVar8 + 0x10), lVar23 != 0)) {
      do {
        if (*(long *)(lVar8 + 0x60) == 0) {
          uVar6 = 0xffff8000;
        }
        else {
          uVar6 = 0xffffffff;
          plVar25 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
          do {
            lVar14 = *plVar25;
            uVar6 = uVar6 + 1;
            plVar25 = plVar25 + 4;
          } while (lVar14 != *(long *)(lVar8 + 0x60));
        }
        uVar4 = 1 << (ulong)(uVar6 & 0x1f);
        plVar25 = param_1;
        if ((long *)param_1[0x14] != (long *)0x0) {
          plVar25 = (long *)param_1[0x14];
        }
        if (((*(uint *)((long)plVar25 + 0x74) & uVar4) == 0) &&
           (*(uint *)((long)plVar25 + 0x74) = *(uint *)((long)plVar25 + 0x74) | uVar4, uVar6 == 1))
        {
          sqlite3OpenTempDatabase(plVar25);
        }
        *(uint *)(plVar25 + 0xe) = *(uint *)(plVar25 + 0xe) | uVar4;
        sqlite3RefillIndex(param_1,lVar23,0xffffffff);
        lVar23 = *(long *)(lVar23 + 0x28);
      } while (lVar23 != 0);
      if (lVar26 == 0) goto LAB_0109b76c;
    }
    if (*(long *)(lVar26 + 0x2f8) != 0) {
LAB_0109b724:
      measureAllocationSize(lVar26,dest);
      return;
    }
    if (*(____u8 *)(lVar26 + 0x1e8) <= dest) {
LAB_0109b76c:
      if (sqlite3Config != 0) {
        iVar7 = (*DAT_01118580)(dest);
        sqlite3Stat = sqlite3Stat - iVar7;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
                    /* WARNING: Could not recover jumptable at 0x0109b7d0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (*DAT_01118570)(dest);
      return;
    }
    if (dest < *(____u8 *)(lVar26 + 0x1d8)) {
      if (dest < *(____u8 *)(lVar26 + 0x1e0)) goto LAB_0109b76c;
      uVar22 = *(undefined8 *)(lVar26 + 0x1c0);
      *(____u8 *)(lVar26 + 0x1c0) = dest;
    }
    else {
      uVar22 = *(undefined8 *)(lVar26 + 0x1d0);
      *(____u8 *)(lVar26 + 0x1d0) = dest;
    }
LAB_0109b894:
    *(undefined8 *)dest = uVar22;
    return;
  }
  lVar8 = sqlite3FindIndex(lVar26,dest,uVar22);
  if (*(long *)(lVar26 + 0x2f8) == 0) {
    if (dest < *(____u8 *)(lVar26 + 0x1e8)) {
      if (dest < *(____u8 *)(lVar26 + 0x1d8)) {
        if (dest < *(____u8 *)(lVar26 + 0x1e0)) goto LAB_0109b7f8;
        uVar22 = *(undefined8 *)(lVar26 + 0x1c0);
        *(____u8 *)(lVar26 + 0x1c0) = dest;
      }
      else {
        uVar22 = *(undefined8 *)(lVar26 + 0x1d0);
        *(____u8 *)(lVar26 + 0x1d0) = dest;
      }
      *(undefined8 *)dest = uVar22;
    }
    else {
LAB_0109b7f8:
      if (sqlite3Config != 0) {
        iVar7 = (*DAT_01118580)(dest);
        sqlite3Stat = sqlite3Stat - iVar7;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(dest);
    }
  }
  else {
    measureAllocationSize(lVar26,dest);
  }
  if (lVar8 != 0) {
    sqlite3BeginWriteOperation(param_1,0,uVar24);
    sqlite3RefillIndex(param_1,lVar8,0xffffffff);
    return;
  }
  pcVar9 = "unable to identify the object to be reindexed";
LAB_0109afa8:
  sqlite3ErrorMsg(param_1,pcVar9);
  return;
}

