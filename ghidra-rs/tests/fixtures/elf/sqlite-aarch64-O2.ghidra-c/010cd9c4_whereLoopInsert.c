
undefined8 whereLoopInsert(long *param_1,ulong *param_2)

{
  bool bVar1;
  long lVar2;
  uint uVar3;
  ushort uVar4;
  ushort uVar5;
  ushort uVar6;
  ushort uVar7;
  short sVar8;
  short sVar9;
  short sVar10;
  uint uVar11;
  int iVar12;
  int iVar13;
  undefined8 *puVar14;
  ulong *puVar15;
  undefined8 uVar16;
  long lVar17;
  long *plVar18;
  long lVar19;
  ulong uVar20;
  short sVar21;
  ushort *puVar22;
  ulong *puVar23;
  ulong uVar24;
  ulong uVar25;
  long lVar26;
  ulong *puVar27;
  ulong uVar28;
  ulong uVar29;
  
  if (*(int *)((long)param_1 + 0x2c) == 0) {
    if ((undefined2 *)param_1[4] != (undefined2 *)0x0) {
      *(undefined2 *)param_1[4] = 0;
    }
    return 0x65;
  }
  *(int *)((long)param_1 + 0x2c) = *(int *)((long)param_1 + 0x2c) + -1;
  plVar18 = (undefined8 *)*param_1 + 10;
  lVar19 = *plVar18;
  lVar26 = **(long **)*param_1;
  if ((lVar19 != 0) && (uVar11 = (uint)param_2[5], (uVar11 >> 9 & 1) != 0)) {
    do {
      if ((*(char *)(lVar19 + 0x10) == (char)param_2[2]) &&
         (uVar3 = *(uint *)(lVar19 + 0x28), (uVar3 >> 9 & 1) != 0)) {
        uVar4 = *(ushort *)(lVar19 + 0x2c);
        uVar5 = *(ushort *)(lVar19 + 0x2e);
        uVar6 = *(ushort *)((long)param_2 + 0x2c);
        uVar7 = *(ushort *)((long)param_2 + 0x2e);
        iVar13 = (uint)uVar4 - (uint)uVar5;
        iVar12 = (uint)uVar6 - (uint)uVar7;
        if (iVar13 < iVar12) {
          sVar8 = *(short *)(lVar19 + 0x14);
          sVar9 = *(short *)((long)param_2 + 0x14);
          if (sVar9 < sVar8) {
            if ((uVar7 <= uVar5) && (*(short *)(lVar19 + 0x16) <= *(short *)((long)param_2 + 0x16)))
            goto LAB_010cdac0;
            goto LAB_010cdb18;
          }
          if ((uint)uVar5 <= (uint)uVar7 && uVar7 != uVar5) goto LAB_010cdb18;
LAB_010cdac0:
          if (uVar4 != 0) {
            uVar20 = (ulong)uVar4;
            do {
              lVar17 = *(long *)(*(long *)(lVar19 + 0x38) + (uVar20 - 1) * 8);
              if (lVar17 != 0) {
                uVar24 = (ulong)uVar6;
                do {
                  if ((long)uVar24 < 1) goto LAB_010cdb18;
                  lVar2 = uVar24 * 8;
                  uVar24 = uVar24 - 1;
                } while (*(long *)(param_2[7] + lVar2 + -8) != lVar17);
              }
              bVar1 = 1 < (long)uVar20;
              uVar20 = uVar20 - 1;
            } while (bVar1);
          }
          if (((uVar11 >> 6 & 1) == 0) && ((uVar3 >> 6 & 1) != 0)) goto LAB_010cdb18;
          sVar10 = *(short *)(lVar19 + 0x16);
          if (sVar9 <= sVar8) {
            sVar8 = sVar9;
          }
          *(short *)((long)param_2 + 0x14) = sVar8;
          sVar21 = *(short *)((long)param_2 + 0x16);
          if (sVar10 <= *(short *)((long)param_2 + 0x16)) {
            sVar21 = sVar10 + -1;
          }
LAB_010cda4c:
          *(short *)((long)param_2 + 0x16) = sVar21;
        }
        else {
LAB_010cdb18:
          if (iVar12 < iVar13) {
            sVar9 = *(short *)((long)param_2 + 0x14);
            sVar8 = *(short *)(lVar19 + 0x14);
            if (sVar8 < sVar9) {
              if ((uVar5 <= uVar7) &&
                 (*(short *)((long)param_2 + 0x16) <= *(short *)(lVar19 + 0x16))) goto LAB_010cdb54;
            }
            else if (uVar5 <= uVar7) {
LAB_010cdb54:
              if (uVar6 != 0) {
                uVar20 = (ulong)uVar6;
                do {
                  lVar17 = *(long *)(param_2[7] + (uVar20 - 1) * 8);
                  if (lVar17 != 0) {
                    uVar24 = (ulong)uVar4;
                    do {
                      if ((long)uVar24 < 1) goto LAB_010cda50;
                      lVar2 = uVar24 * 8;
                      uVar24 = uVar24 - 1;
                    } while (*(long *)(*(long *)(lVar19 + 0x38) + lVar2 + -8) != lVar17);
                  }
                  bVar1 = 1 < (long)uVar20;
                  uVar20 = uVar20 - 1;
                } while (bVar1);
              }
              if (((uVar11 >> 6 & 1) == 0) || ((uVar3 >> 6 & 1) != 0)) {
                sVar10 = *(short *)(lVar19 + 0x16);
                sVar21 = *(short *)((long)param_2 + 0x16);
                if (sVar8 <= sVar9) {
                  sVar8 = sVar9;
                }
                *(short *)((long)param_2 + 0x14) = sVar8;
                if (sVar21 <= sVar10) {
                  sVar21 = sVar10 + 1;
                }
                goto LAB_010cda4c;
              }
            }
          }
        }
      }
LAB_010cda50:
      lVar19 = *(long *)(lVar19 + 0x40);
    } while (lVar19 != 0);
  }
  puVar22 = (ushort *)param_1[4];
  if (puVar22 == (ushort *)0x0) {
    puVar14 = (undefined8 *)whereLoopFindLesser(plVar18,param_2);
    if (puVar14 == (undefined8 *)0x0) {
      return 0;
    }
    puVar27 = (ulong *)*puVar14;
    if (puVar27 == (ulong *)0x0) {
      puVar27 = (ulong *)sqlite3DbMallocRawNN(lVar26,0x60);
      *puVar14 = puVar27;
      if (puVar27 == (ulong *)0x0) {
        return 7;
      }
      *(undefined2 *)((long)puVar27 + 0x2c) = 0;
      *(undefined2 *)(puVar27 + 6) = 3;
      *(undefined4 *)(puVar27 + 5) = 0;
      puVar27[7] = (ulong)(puVar27 + 9);
      puVar27[8] = 0;
    }
    else {
      puVar15 = puVar27 + 8;
      uVar20 = *puVar15;
      while (((uVar20 != 0 &&
              (puVar15 = (ulong *)whereLoopFindLesser(puVar15,param_2), puVar15 != (ulong *)0x0)) &&
             (puVar14 = (undefined8 *)*puVar15, puVar14 != (undefined8 *)0x0))) {
        *puVar15 = puVar14[8];
        whereLoopClear(lVar26,puVar14);
        if (lVar26 == 0) {
LAB_010cdcec:
          if (sqlite3Config != 0) {
            iVar13 = (*DAT_01118580)(puVar14);
            sqlite3Stat = sqlite3Stat - iVar13;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar14);
        }
        else if (*(long *)(lVar26 + 0x2f8) == 0) {
          if (*(undefined8 **)(lVar26 + 0x1e8) <= puVar14) goto LAB_010cdcec;
          if (puVar14 < *(undefined8 **)(lVar26 + 0x1d8)) {
            if (puVar14 < *(undefined8 **)(lVar26 + 0x1e0)) goto LAB_010cdcec;
            uVar16 = *(undefined8 *)(lVar26 + 0x1c0);
            *(undefined8 **)(lVar26 + 0x1c0) = puVar14;
            *puVar14 = uVar16;
          }
          else {
            uVar16 = *(undefined8 *)(lVar26 + 0x1d0);
            *(undefined8 **)(lVar26 + 0x1d0) = puVar14;
            *puVar14 = uVar16;
          }
        }
        else {
          measureAllocationSize(lVar26,puVar14);
        }
        uVar20 = *puVar15;
      }
    }
    whereLoopClearUnion(lVar26,puVar27);
    iVar13 = whereLoopResize(lVar26,puVar27,*(undefined2 *)((long)param_2 + 0x2c));
    if (iVar13 == 0) {
      uVar28 = param_2[3];
      uVar25 = param_2[2];
      uVar24 = param_2[5];
      uVar20 = param_2[4];
      uVar29 = *param_2;
      puVar27[1] = param_2[1];
      *puVar27 = uVar29;
      puVar27[3] = uVar28;
      puVar27[2] = uVar25;
      puVar27[5] = uVar24;
      puVar27[4] = uVar20;
      memcpyFast((____u8)puVar27[7],(____const_u8)param_2[7],
                 (ulong)*(ushort *)((long)puVar27 + 0x2c) << 3);
      if (((uint)param_2[5] >> 10 & 1) == 0) {
        uVar16 = 0;
        if (((uint)param_2[5] >> 0xe & 1) != 0) {
          param_2[4] = 0;
        }
      }
      else {
        uVar16 = 0;
        *(undefined1 *)((long)param_2 + 0x1c) = 0;
      }
    }
    else {
      uVar16 = 7;
      puVar27[3] = 0;
      puVar27[2] = 0;
      puVar27[5] = 0;
      puVar27[4] = 0;
      puVar27[1] = 0;
      *puVar27 = 0;
    }
    if ((*(byte *)((long)puVar27 + 0x29) >> 2 & 1) != 0) {
      return uVar16;
    }
    if (puVar27[4] == 0) {
      return uVar16;
    }
    if (((*(ushort *)(puVar27[4] + 99) ^ 0xffff) & 3) == 0) {
      puVar27[4] = 0;
      return uVar16;
    }
    return uVar16;
  }
  if (*(short *)((long)param_2 + 0x2c) == 0) {
    return 0;
  }
  uVar20 = *param_2;
  uVar5 = *(ushort *)((long)param_2 + 0x14);
  puVar27 = (ulong *)(puVar22 + 4);
  uVar4 = *puVar22;
  uVar24 = (ulong)uVar4;
  uVar6 = *(ushort *)((long)param_2 + 0x16);
  if (uVar24 != 0) {
    puVar15 = puVar27;
    uVar25 = uVar24;
    do {
      if (((short)uVar5 <= (short)(ushort)puVar15[1]) &&
         ((uVar20 & (*puVar15 ^ 0xffffffffffffffff)) == 0)) goto LAB_010cde40;
      if (((short)(ushort)puVar15[1] <= (short)uVar5) &&
         ((*puVar15 & (uVar20 ^ 0xffffffffffffffff)) == 0)) {
        return 0;
      }
      uVar11 = (int)uVar25 - 1;
      uVar25 = (ulong)uVar11;
      puVar15 = puVar15 + 2;
    } while ((uVar11 & 0xffff) != 0);
    if (2 < uVar4) {
      lVar19 = uVar24 - 1;
      puVar23 = (ulong *)(puVar22 + 0xc);
      do {
        puVar15 = puVar23;
        if ((short)(ushort)puVar27[1] <= (short)(ushort)puVar23[1]) {
          puVar15 = puVar27;
        }
        lVar19 = lVar19 + -1;
        puVar23 = puVar23 + 2;
        puVar27 = puVar15;
      } while (lVar19 != 0);
      if ((short)(ushort)puVar15[1] <= (short)uVar5) {
        return 0;
      }
      goto LAB_010cde40;
    }
  }
  puVar15 = puVar27 + uVar24 * 2;
  *puVar22 = uVar4 + 1;
  *(ushort *)((long)puVar15 + 10) = uVar6;
LAB_010cde40:
  *puVar15 = uVar20;
  *(ushort *)(puVar15 + 1) = uVar5;
  if ((short)uVar6 < (short)*(ushort *)((long)puVar15 + 10)) {
    *(ushort *)((long)puVar15 + 10) = uVar6;
  }
  return 0;
}

