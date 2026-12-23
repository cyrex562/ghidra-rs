
ulong vdbePmaReaderNext(long *param_1)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  long lVar9;
  ulong uVar10;
  ulong uVar11;
  long lVar12;
  long *plVar13;
  long *plVar14;
  long lVar15;
  long lVar16;
  uint uVar17;
  long lVar18;
  int iVar19;
  long lVar20;
  ulong uVar21;
  int iVar22;
  ulong local_78;
  undefined1 auStack_70 [4];
  byte local_6c [12];
  
  local_78 = 0;
  if (*param_1 < param_1[1]) {
LAB_0107b164:
    uVar5 = vdbePmaReadVarint(param_1,&local_78);
    if (uVar5 == 0) {
      *(undefined4 *)((long)param_1 + 0x14) = (undefined4)local_78;
      uVar10 = vdbePmaReadBlob(param_1,local_78 & 0xffffffff,param_1 + 5);
      return uVar10;
    }
LAB_0107b174:
    return (ulong)uVar5;
  }
  plVar13 = (long *)param_1[9];
  if (plVar13 != (long *)0x0) {
    lVar15 = plVar13[1];
    lVar20 = plVar13[2];
    plVar14 = (long *)plVar13[7];
    uVar5 = *(uint *)(*(long *)(*plVar13 + 0x10) + 0xc);
    lVar16 = (long)(int)uVar5;
    lVar9 = sqlite3Malloc(lVar16);
    if (lVar9 == 0) {
      uVar5 = 0;
      uVar10 = 0;
      lVar18 = 0;
      plVar14 = (long *)0x0;
      uVar7 = 7;
    }
    else {
      lVar18 = 0;
      if (lVar16 != 0) {
        lVar18 = lVar20 / lVar16;
      }
      uVar7 = 0;
      lVar18 = lVar18 * lVar16;
      uVar10 = lVar20 - lVar18;
    }
    uVar21 = uVar10 & 0xffffffff;
    do {
      iVar8 = (int)uVar21;
      iVar22 = (int)uVar10;
      lVar16 = *(long *)(lVar15 + 0x18) + (long)*(int *)(*(long *)(lVar15 + 0x10) + 4) * 0x50;
      if (*(long *)(lVar16 + 0x18) == 0) {
LAB_0107b40c:
        uVar6 = 0;
        break;
      }
      uVar6 = *(uint *)(lVar16 + 0x14);
      uVar11 = (ulong)(int)uVar6;
      lVar12 = lVar18 + iVar22 + uVar11;
      do {
        uVar11 = uVar11 >> 7;
        lVar12 = lVar12 + 1;
      } while (uVar11 != 0);
      if (lVar20 + (int)plVar13[3] < lVar12) goto LAB_0107b40c;
      if (uVar6 < 0x80) {
        iVar8 = 1;
        local_6c[0] = (byte)uVar6;
LAB_0107b2f8:
        iVar22 = iVar8;
        do {
          while( true ) {
            if (uVar7 != 0) goto joined_r0x0107b404;
            iVar19 = (int)uVar10;
            iVar2 = iVar22;
            if ((int)(uVar5 - iVar19) <= iVar22) {
              iVar2 = uVar5 - iVar19;
            }
            memcpyFast((____u8)(lVar9 + iVar19),local_6c + (iVar8 - iVar22),(long)iVar2);
            uVar10 = (ulong)(uint)(iVar2 + iVar19);
            if (iVar2 + iVar19 == uVar5) break;
            uVar7 = 0;
            iVar19 = iVar22 - iVar2;
            bVar1 = iVar22 < iVar2;
            iVar22 = iVar19;
            if (iVar19 == 0 || bVar1) goto joined_r0x0107b404;
          }
          iVar19 = (int)uVar21;
          uVar7 = (**(code **)(*plVar14 + 0x18))
                            (plVar14,lVar9 + iVar19,uVar5 - iVar19,lVar18 + iVar19);
          uVar21 = 0;
          uVar10 = 0;
          lVar18 = lVar18 + (int)uVar5;
          iVar19 = iVar22 - iVar2;
          bVar1 = iVar2 <= iVar22;
          iVar22 = iVar19;
        } while (iVar19 != 0 && bVar1);
      }
      else {
        if (uVar6 >> 0xe == 0) {
          local_6c[1] = (byte)uVar6 & 0x7f;
          iVar8 = 2;
          local_6c[0] = (byte)(uVar6 >> 7) | 0x80;
          goto LAB_0107b2f8;
        }
        iVar8 = putVarint64(local_6c);
        if (0 < iVar8) goto LAB_0107b2f8;
      }
joined_r0x0107b404:
      if (0 < (int)uVar6) {
        lVar16 = *(long *)(lVar16 + 0x28);
        uVar17 = uVar6;
        do {
          while( true ) {
            if (uVar7 != 0) goto LAB_0107b228;
            iVar8 = (int)uVar10;
            uVar3 = uVar17;
            if ((int)(uVar5 - iVar8) <= (int)uVar17) {
              uVar3 = uVar5 - iVar8;
            }
            memcpyFast((____u8)(lVar9 + iVar8),(____const_u8)(lVar16 + (int)(uVar6 - uVar17)),
                       (long)(int)uVar3);
            uVar10 = (ulong)(uVar3 + iVar8);
            if (uVar3 + iVar8 == uVar5) break;
            uVar7 = 0;
            uVar4 = uVar17 - uVar3;
            bVar1 = (int)uVar17 < (int)uVar3;
            uVar17 = uVar4;
            if (uVar4 == 0 || bVar1) goto LAB_0107b228;
          }
          iVar8 = (int)uVar21;
          uVar7 = (**(code **)(*plVar14 + 0x18))(plVar14,lVar9 + iVar8,uVar5 - iVar8,lVar18 + iVar8)
          ;
          uVar21 = 0;
          uVar10 = 0;
          lVar18 = lVar18 + (int)uVar5;
          uVar4 = uVar17 - uVar3;
          bVar1 = (int)uVar3 <= (int)uVar17;
          uVar17 = uVar4;
        } while (uVar4 != 0 && bVar1);
      }
LAB_0107b228:
      iVar8 = (int)uVar21;
      iVar22 = (int)uVar10;
      uVar6 = vdbeMergeEngineStep(plVar13[1],auStack_70);
    } while (uVar6 == 0);
    if (uVar7 == 0) {
      if (lVar9 != 0) {
        if (iVar22 - iVar8 == 0 || iVar22 < iVar8) {
          uVar7 = 0;
        }
        else {
          uVar7 = (**(code **)(*plVar14 + 0x18))
                            (plVar14,lVar9 + iVar8,iVar22 - iVar8,lVar18 + iVar8);
        }
        plVar13[8] = lVar18 + iVar22;
        goto LAB_0107b484;
      }
      uVar7 = 0;
      plVar13[8] = lVar18 + iVar22;
    }
    else {
      plVar13[8] = lVar18 + iVar22;
      if (lVar9 != 0) {
LAB_0107b484:
        if (sqlite3Config != 0) {
          iVar8 = (*DAT_01118580)(lVar9);
          sqlite3Stat = sqlite3Stat - iVar8;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(lVar9);
      }
    }
    if (uVar6 != 0) {
      uVar7 = uVar6;
    }
    uVar10 = (ulong)uVar7;
    plVar13[6] = plVar13[8];
    plVar13[5] = plVar13[7];
    if (plVar13[6] == plVar13[2]) {
      *(undefined4 *)((long)plVar13 + 0x1c) = 1;
    }
    if (uVar7 != 0) goto LAB_0107b510;
    if (*(int *)((long)plVar13 + 0x1c) == 0) {
      uVar5 = vdbePmaReaderSeek(*plVar13,param_1,plVar13 + 5);
      if (uVar5 != 0) goto LAB_0107b174;
      goto LAB_0107b164;
    }
  }
  uVar10 = 0;
LAB_0107b510:
  lVar15 = param_1[4];
  if (lVar15 != 0) {
    if (sqlite3Config != 0) {
      iVar8 = (*DAT_01118580)(lVar15);
      sqlite3Stat = sqlite3Stat - iVar8;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar15);
  }
  lVar15 = param_1[6];
  if (lVar15 != 0) {
    if (sqlite3Config != 0) {
      iVar8 = (*DAT_01118580)(lVar15);
      sqlite3Stat = sqlite3Stat - iVar8;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar15);
  }
  if (param_1[8] != 0) {
    (**(code **)(*(long *)param_1[3] + 0x90))((long *)param_1[3],0);
  }
  lVar15 = param_1[9];
  if (lVar15 != 0) {
    vdbeMergeEngineFree(*(undefined8 *)(lVar15 + 8));
    if (sqlite3Config != 0) {
      iVar8 = (*DAT_01118580)(lVar15);
      sqlite3Stat = sqlite3Stat - iVar8;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar15);
  }
  param_1[3] = 0;
  param_1[2] = 0;
  param_1[5] = 0;
  param_1[4] = 0;
  param_1[7] = 0;
  param_1[6] = 0;
  param_1[9] = 0;
  param_1[8] = 0;
  param_1[1] = 0;
  *param_1 = 0;
  return uVar10;
}

