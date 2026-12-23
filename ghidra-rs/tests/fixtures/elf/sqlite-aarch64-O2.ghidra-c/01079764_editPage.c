
undefined8 editPage(long param_1,int param_2,uint param_3,int param_4,long param_5)

{
  ulong uVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  ushort uVar5;
  undefined2 uVar6;
  int iVar7;
  undefined8 uVar8;
  ulong uVar9;
  ulong uVar10;
  long lVar11;
  ulong uVar12;
  ulong uVar13;
  ulong uVar14;
  int iVar15;
  long lVar16;
  long lVar17;
  uint uVar18;
  int iVar19;
  ulong uVar20;
  ____u8 puVar21;
  int iVar22;
  ulong uVar23;
  ulong local_68;
  
  lVar16 = *(long *)(param_1 + 0x50);
  bVar2 = *(byte *)(param_1 + 9);
  lVar11 = *(long *)(param_1 + 0x60);
  uVar20 = (ulong)*(ushort *)(param_1 + 0x18);
  uVar12 = (ulong)param_3;
  bVar3 = *(byte *)(param_1 + 0xc);
  uVar18 = (uint)*(ushort *)(param_1 + 0x18);
  iVar15 = (int)lVar16;
  if (param_2 < (int)param_3) {
    iVar7 = 0;
    bVar4 = *(byte *)(param_1 + 10);
    lVar17 = (long)param_2;
    uVar9 = 0;
    uVar10 = 0;
    uVar14 = lVar16 + (ulong)*(uint *)(*(long *)(param_1 + 0x48) + 0x38);
    do {
      uVar13 = *(ulong *)(*(long *)(param_5 + 0x10) + lVar17 * 8);
      if (lVar16 + (ulong)bVar2 + (ulong)bVar4 + 8 <= uVar13 && uVar13 < uVar14) {
        uVar5 = *(ushort *)(*(long *)(param_5 + 0x18) + lVar17 * 2);
        uVar23 = uVar13 + uVar5;
        if (uVar10 == uVar23) {
          uVar9 = (ulong)((int)uVar9 + (uint)uVar5);
        }
        else {
          if (uVar10 != 0) {
            freeSpace(param_1,(int)uVar10 - iVar15,uVar9);
          }
          uVar9 = (ulong)uVar5;
          if (uVar14 < uVar23) {
            iVar7 = 0;
            goto LAB_010798fc;
          }
        }
        iVar7 = iVar7 + 1;
        uVar10 = uVar13;
      }
      lVar17 = lVar17 + 1;
    } while ((int)param_3 != lVar17);
    if (uVar10 != 0) {
      freeSpace(param_1,(int)uVar10 - iVar15,uVar9);
    }
    if ((int)uVar18 < iVar7) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11cc9,&DAT_01004379);
      return 0xb;
    }
LAB_010798fc:
    memmoveFast(*(____u8 *)(param_1 + 0x60),*(____u8 *)(param_1 + 0x60) + (iVar7 << 1),uVar20 << 1);
    uVar20 = (ulong)(uVar18 - iVar7);
  }
  iVar7 = param_2 + uVar18 + (uint)bVar3;
  uVar14 = lVar11 + (param_4 << 1);
  if ((int)(param_4 + param_3) < iVar7) {
    lVar17 = *(long *)(param_1 + 0x50);
    lVar11 = (long)(int)(param_4 + param_3);
    bVar3 = *(byte *)(param_1 + 9);
    bVar4 = *(byte *)(param_1 + 10);
    iVar19 = 0;
    uVar13 = 0;
    uVar9 = 0;
    uVar10 = lVar17 + (ulong)*(uint *)(*(long *)(param_1 + 0x48) + 0x38);
    do {
      uVar23 = *(ulong *)(*(long *)(param_5 + 0x10) + lVar11 * 8);
      if (lVar17 + (ulong)bVar3 + (ulong)bVar4 + 8 <= uVar23 && uVar23 < uVar10) {
        uVar5 = *(ushort *)(*(long *)(param_5 + 0x18) + lVar11 * 2);
        uVar1 = uVar23 + uVar5;
        if (uVar9 == uVar1) {
          uVar13 = (ulong)((int)uVar13 + (uint)uVar5);
        }
        else {
          if (uVar9 != 0) {
            freeSpace(param_1,(int)uVar9 - (int)lVar17,uVar13);
          }
          uVar13 = (ulong)uVar5;
          if (uVar10 < uVar1) {
            iVar19 = 0;
            goto LAB_010799f8;
          }
        }
        iVar19 = iVar19 + 1;
        uVar9 = uVar23;
      }
      lVar11 = lVar11 + 1;
    } while (iVar7 != lVar11);
    if (uVar9 != 0) {
      freeSpace(param_1,(int)uVar9 - (int)lVar17,uVar13);
    }
LAB_010799f8:
    uVar20 = (ulong)(uint)((int)uVar20 - iVar19);
  }
  lVar11 = lVar16 + (ulong)bVar2;
  local_68 = lVar16 + (ulong)(ushort)((*(ushort *)(lVar11 + 5) >> 8 | *(ushort *)(lVar11 + 5) << 8)
                                     - 1) + 1;
  if ((uVar14 <= local_68) && (local_68 <= *(ulong *)(param_1 + 0x58))) {
    iVar7 = param_2 - param_3;
    if (iVar7 != 0 && (int)param_3 <= param_2) {
      puVar21 = *(____u8 *)(param_1 + 0x60);
      iVar19 = param_4;
      if (iVar7 <= param_4) {
        iVar19 = iVar7;
      }
      memmoveFast(puVar21 + (iVar19 << 1),puVar21,(long)((int)uVar20 << 1));
      iVar7 = pageInsertArray(param_1,uVar14,&local_68,puVar21,param_3,iVar19,param_5);
      if (iVar7 != 0) goto LAB_01079b70;
      uVar20 = (ulong)(uint)((int)uVar20 + iVar19);
    }
    iVar7 = (int)uVar20;
    uVar10 = (ulong)*(byte *)(param_1 + 0xc);
    if (*(byte *)(param_1 + 0xc) != 0) {
      lVar16 = 0xe;
      do {
        iVar7 = param_2 + (uint)*(ushort *)(param_1 + lVar16 * 2);
        iVar19 = iVar7 - param_3;
        if ((-1 < iVar19) && (iVar19 < param_4)) {
          iVar22 = (int)uVar20;
          puVar21 = (____u8)(*(long *)(param_1 + 0x60) + (ulong)(uint)(iVar19 * 2));
          if (iVar22 - iVar19 != 0 && iVar19 <= iVar22) {
            memmoveFast(puVar21 + 2,puVar21,(ulong)(uint)((iVar22 - iVar19) * 2));
          }
          if (*(short *)(*(long *)(param_5 + 0x18) + (long)iVar7 * 2) == 0) {
            computeCellSize(param_5,iVar7);
          }
          iVar7 = pageInsertArray(param_1,uVar14,&local_68,puVar21,iVar7,1,param_5);
          if (iVar7 != 0) goto LAB_01079b70;
          uVar10 = (ulong)*(byte *)(param_1 + 0xc);
          uVar20 = (ulong)(iVar22 + 1);
        }
        iVar7 = (int)uVar20;
        uVar9 = lVar16 - 0xd;
        lVar16 = lVar16 + 1;
      } while (uVar9 < uVar10);
    }
    iVar7 = pageInsertArray(param_1,uVar14,&local_68,*(long *)(param_1 + 0x60) + (long)(iVar7 << 1),
                            iVar7 + param_3,param_4 - iVar7,param_5);
    if (iVar7 == 0) {
      *(short *)(param_1 + 0x18) = (short)param_4;
      *(undefined1 *)(param_1 + 0xc) = 0;
      *(char *)(lVar11 + 3) = (char)((uint)param_4 >> 8);
      *(undefined1 *)(lVar11 + 4) = *(undefined1 *)(param_1 + 0x18);
      *(ushort *)(lVar11 + 5) =
           (ushort)((uint)((int)local_68 - iVar15) >> 8) & 0xff |
           (ushort)(((int)local_68 - iVar15 & 0xff00ffU) << 8);
      return 0;
    }
  }
LAB_01079b70:
  if (0 < param_4) {
    lVar11 = *(long *)(param_5 + 0x18);
    iVar15 = param_4 + 1;
    uVar20 = -(ulong)(param_3 >> 0x1f) & 0xfffffffe00000000 | uVar12 << 1;
    uVar14 = -(ulong)(param_3 >> 0x1f) & 0xfffffff800000000 | uVar12 << 3;
    do {
      if (*(short *)(lVar11 + uVar20) == 0) {
        uVar6 = (**(code **)(*(long *)(param_5 + 8) + 0x78))
                          (*(long *)(param_5 + 8),
                           *(undefined8 *)(*(long *)(param_5 + 0x10) + uVar14));
        lVar11 = *(long *)(param_5 + 0x18);
        *(undefined2 *)(lVar11 + uVar20) = uVar6;
      }
      iVar15 = iVar15 + -1;
      uVar20 = uVar20 + 2;
      uVar14 = uVar14 + 8;
    } while (1 < iVar15);
  }
  uVar8 = rebuildPage(param_5,uVar12,param_4,param_1);
  return uVar8;
}

