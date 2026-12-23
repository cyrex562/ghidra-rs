
ulong vdbeSorterFlushPMA(long param_1)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  ulong uVar6;
  long lVar7;
  uint *puVar8;
  uint *puVar9;
  int iVar10;
  ulong uVar11;
  undefined8 *puVar12;
  long *plVar13;
  long lVar14;
  uint uVar15;
  long lVar16;
  long lVar17;
  uint uVar18;
  int iVar19;
  ulong uVar20;
  uint uVar21;
  undefined4 local_7c;
  long local_78;
  ulong local_70 [2];
  
  puVar12 = (undefined8 *)(param_1 + 0xa8);
  plVar13 = (long *)*puVar12;
  *(undefined1 *)(param_1 + 0x58) = 1;
  lVar14 = *(long *)(*(long *)(param_1 + 0x70) + 0x20);
  if (plVar13 == (long *)0x0) {
    uVar6 = vdbeSorterOpenTempFile(lVar14,0,puVar12);
    if ((int)uVar6 != 0) {
      return uVar6;
    }
    plVar13 = (long *)*puVar12;
  }
  puVar12 = (undefined8 *)(param_1 + 0x38);
  local_70[0] = *(long *)(param_1 + 0xb0) + (long)*(int *)(param_1 + 0x48) + 9;
  if (((long)local_70[0] <= (long)*(int *)(lVar14 + 0xb8)) && (2 < *(int *)*plVar13)) {
    local_78 = 0;
    local_7c = 0x1000;
    (**(code **)((int *)*plVar13 + 0x14))(plVar13,6,&local_7c);
    (**(code **)(*plVar13 + 0x50))(plVar13,5,local_70);
    (**(code **)(*plVar13 + 0x88))(plVar13,0,local_70[0] & 0xffffffff,&local_78);
    if (local_78 != 0) {
      (**(code **)(*plVar13 + 0x90))(plVar13,0);
    }
  }
  uVar6 = vdbeSorterSort(param_1 + 0x60,puVar12);
  if ((int)uVar6 != 0) {
    return uVar6;
  }
  plVar13 = *(long **)(param_1 + 0xa8);
  lVar14 = *(long *)(param_1 + 0xb0);
  uVar18 = *(uint *)(*(long *)(param_1 + 0x70) + 0xc);
  lVar16 = (long)(int)uVar18;
  lVar7 = sqlite3Malloc(lVar16);
  if (lVar7 == 0) {
    uVar18 = 0;
    uVar11 = 0;
    lVar17 = 0;
    plVar13 = (long *)0x0;
    uVar6 = 7;
  }
  else {
    lVar17 = 0;
    if (lVar16 != 0) {
      lVar17 = lVar14 / lVar16;
    }
    uVar6 = 0;
    lVar17 = lVar17 * lVar16;
    uVar11 = lVar14 - lVar17;
  }
  uVar21 = *(uint *)(param_1 + 0x48);
  *(int *)(param_1 + 0x98) = *(int *)(param_1 + 0x98) + 1;
  if (uVar21 < 0x80) {
    local_70[0] = CONCAT71(local_70[0]._1_7_,(char)uVar21);
    iVar5 = 1;
  }
  else if (uVar21 >> 0xe == 0) {
    iVar5 = 2;
    local_70[0] = CONCAT71(CONCAT61(local_70[0]._2_6_,(char)uVar21),(char)(uVar21 >> 7)) &
                  0xffffffffffff7fff | 0x80;
  }
  else {
    iVar5 = putVarint64(local_70);
    if (iVar5 < 1) {
      uVar20 = uVar11 & 0xffffffff;
      goto LAB_0107a35c;
    }
  }
  uVar20 = uVar11 & 0xffffffff;
  iVar19 = iVar5;
  do {
    while( true ) {
      if ((int)uVar6 != 0) goto LAB_0107a35c;
      iVar10 = (int)uVar20;
      iVar4 = iVar19;
      if ((int)(uVar18 - iVar10) <= iVar19) {
        iVar4 = uVar18 - iVar10;
      }
      memcpyFast((____u8)(lVar7 + iVar10),(____const_u8)((long)local_70 + (long)(iVar5 - iVar19)),
                 (long)iVar4);
      uVar20 = (ulong)(uint)(iVar4 + iVar10);
      if (iVar4 + iVar10 == uVar18) break;
      uVar6 = 0;
      iVar10 = iVar19 - iVar4;
      bVar1 = iVar19 < iVar4;
      iVar19 = iVar10;
      if (iVar10 == 0 || bVar1) goto LAB_0107a35c;
    }
    iVar10 = (int)uVar11;
    uVar6 = (**(code **)(*plVar13 + 0x18))(plVar13,lVar7 + iVar10,uVar18 - iVar10,lVar17 + iVar10);
    uVar11 = 0;
    uVar20 = 0;
    lVar17 = lVar17 + (int)uVar18;
    iVar10 = iVar19 - iVar4;
    bVar1 = iVar4 <= iVar19;
    iVar19 = iVar10;
  } while (iVar10 != 0 && bVar1);
LAB_0107a35c:
  iVar5 = (int)uVar11;
  iVar19 = (int)uVar20;
  if ((uint *)*puVar12 != (uint *)0x0) {
    uVar11 = uVar11 & 0xffffffff;
    puVar9 = (uint *)*puVar12;
    do {
      uVar21 = *puVar9;
      puVar8 = *(uint **)(puVar9 + 2);
      if (uVar21 < 0x80) {
        local_70[0] = CONCAT71(local_70[0]._1_7_,(char)uVar21);
        iVar5 = 1;
LAB_0107a458:
        iVar19 = iVar5;
        do {
          while( true ) {
            if ((int)uVar6 != 0) goto LAB_0107a4d8;
            iVar10 = (int)uVar20;
            iVar4 = iVar19;
            if ((int)(uVar18 - iVar10) <= iVar19) {
              iVar4 = uVar18 - iVar10;
            }
            memcpyFast((____u8)(lVar7 + iVar10),
                       (____const_u8)((long)local_70 + (long)(iVar5 - iVar19)),(long)iVar4);
            uVar20 = (ulong)(uint)(iVar4 + iVar10);
            if (iVar4 + iVar10 == uVar18) break;
            uVar6 = 0;
            iVar10 = iVar19 - iVar4;
            bVar1 = iVar19 < iVar4;
            iVar19 = iVar10;
            if (iVar10 == 0 || bVar1) goto LAB_0107a4d8;
          }
          iVar10 = (int)uVar11;
          uVar6 = (**(code **)(*plVar13 + 0x18))
                            (plVar13,lVar7 + iVar10,uVar18 - iVar10,lVar17 + iVar10);
          uVar11 = 0;
          uVar20 = 0;
          lVar17 = lVar17 + (int)uVar18;
          iVar10 = iVar19 - iVar4;
          bVar1 = iVar4 <= iVar19;
          iVar19 = iVar10;
        } while (iVar10 != 0 && bVar1);
LAB_0107a4d8:
        uVar21 = *puVar9;
      }
      else {
        if (uVar21 >> 0xe == 0) {
          iVar5 = 2;
          local_70[0] = CONCAT71(CONCAT61(local_70[0]._2_6_,(char)uVar21),(char)(uVar21 >> 7)) &
                        0xffffffffffff7fff | 0x80;
          goto LAB_0107a458;
        }
        uVar6 = uVar6 & 0xffffffff;
        iVar5 = putVarint64(local_70,(long)(int)uVar21);
        if (0 < iVar5) goto LAB_0107a458;
      }
      if (0 < (int)uVar21) {
        uVar15 = uVar21;
        do {
          while( true ) {
            if ((int)uVar6 != 0) goto LAB_0107a37c;
            iVar5 = (int)uVar20;
            uVar2 = uVar15;
            if ((int)(uVar18 - iVar5) <= (int)uVar15) {
              uVar2 = uVar18 - iVar5;
            }
            memcpyFast((____u8)(lVar7 + iVar5),
                       (____const_u8)((long)puVar9 + (long)(int)(uVar21 - uVar15) + 0x10),
                       (long)(int)uVar2);
            uVar20 = (ulong)(uVar2 + iVar5);
            if (uVar2 + iVar5 == uVar18) break;
            uVar6 = 0;
            uVar3 = uVar15 - uVar2;
            bVar1 = (int)uVar15 < (int)uVar2;
            uVar15 = uVar3;
            if (uVar3 == 0 || bVar1) goto LAB_0107a37c;
          }
          iVar5 = (int)uVar11;
          uVar6 = (**(code **)(*plVar13 + 0x18))
                            (plVar13,lVar7 + iVar5,uVar18 - iVar5,lVar17 + iVar5);
          uVar11 = 0;
          uVar20 = 0;
          lVar17 = lVar17 + (int)uVar18;
          uVar3 = uVar15 - uVar2;
          bVar1 = (int)uVar2 <= (int)uVar15;
          uVar15 = uVar3;
        } while (uVar3 != 0 && bVar1);
      }
LAB_0107a37c:
      iVar5 = (int)uVar11;
      iVar19 = (int)uVar20;
      if (*(long *)(param_1 + 0x40) == 0) {
        uVar6 = uVar6 & 0xffffffff;
        if (sqlite3Config != 0) {
          iVar4 = (*DAT_01118580)(puVar9);
          sqlite3Stat = sqlite3Stat - iVar4;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar9);
      }
      puVar9 = puVar8;
    } while (puVar8 != (uint *)0x0);
  }
  *puVar12 = 0;
  if ((int)uVar6 == 0) {
    if (lVar7 == 0) {
      *(long *)(param_1 + 0xb0) = lVar17 + iVar19;
      return 0;
    }
    if (iVar19 - iVar5 == 0 || iVar19 < iVar5) {
      uVar6 = 0;
    }
    else {
      uVar6 = (**(code **)(*plVar13 + 0x18))(plVar13,lVar7 + iVar5,iVar19 - iVar5,lVar17 + iVar5);
    }
    *(long *)(param_1 + 0xb0) = lVar17 + iVar19;
  }
  else {
    *(long *)(param_1 + 0xb0) = lVar17 + iVar19;
    if (lVar7 == 0) {
      return uVar6;
    }
  }
  if (sqlite3Config != 0) {
    iVar5 = (*DAT_01118580)(lVar7);
    sqlite3Stat = sqlite3Stat - iVar5;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(lVar7);
  return uVar6 & 0xffffffff;
}

