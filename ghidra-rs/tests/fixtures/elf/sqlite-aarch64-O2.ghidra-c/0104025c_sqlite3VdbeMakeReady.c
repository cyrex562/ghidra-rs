
void sqlite3VdbeMakeReady(long *param_1,long param_2)

{
  long lVar1;
  long lVar2;
  long lVar3;
  usize uVar4;
  int iVar5;
  char cVar6;
  short sVar7;
  bool bVar8;
  ushort uVar9;
  undefined4 uVar10;
  long lVar11;
  long *plVar12;
  uint uVar13;
  long lVar14;
  long lVar15;
  long lVar16;
  ulong uVar17;
  ulong uVar18;
  long lVar19;
  long lVar20;
  long lVar21;
  long lVar22;
  int iVar23;
  uint uVar24;
  ulong uVar25;
  long lVar26;
  long lVar27;
  long lVar28;
  ulong uVar29;
  usize len;
  int local_64;
  
  lVar21 = param_1[0x13];
  iVar23 = *(int *)(param_2 + 0x34);
  iVar5 = *(int *)(param_2 + 0x38);
  param_1[0x17] = *(long *)(param_2 + 0x120);
  local_64 = *(int *)(param_2 + 0x80);
  lVar26 = (long)iVar23;
  lVar19 = *param_1;
  sVar7 = *(short *)(param_2 + 0x108);
  uVar25 = (ulong)sVar7;
  lVar27 = param_1[0x12];
  *(undefined8 *)(param_2 + 0x120) = 0;
  uVar13 = iVar23 + iVar5;
  lVar21 = (long)((int)lVar21 * 0x18);
  iVar5 = *(int *)(param_2 + 0x3c);
  if (lVar26 == 0 && 0 < (int)uVar13) {
    uVar13 = uVar13 + 1;
  }
  resolveP2Values(param_1,&local_64);
  uVar9 = (ushort)*(byte *)(param_2 + 0x20);
  if ((*(byte *)(param_2 + 0x20) != 0) && (uVar9 = 0, *(char *)(param_2 + 0x21) != '\0')) {
    uVar9 = 0x40;
  }
  lVar27 = lVar27 + lVar21;
  uVar29 = iVar5 - lVar21 & 0xfffffffffffffff8;
  uVar9 = *(ushort *)((long)param_1 + 0xce) & 0xffbf | uVar9;
  *(ushort *)((long)param_1 + 0xce) = uVar9;
  if (*(byte *)(param_2 + 0x10b) != 0) {
    *(ushort *)((long)param_1 + 0xce) = uVar9 & 0xfff3 | (*(byte *)(param_2 + 0x10b) & 3) << 2;
    if ((int)uVar13 < 0xb) {
      uVar13 = 10;
    }
    bVar8 = *(char *)(param_2 + 0x10b) != '\x02';
    uVar10 = 4;
    if (bVar8) {
      uVar10 = 8;
    }
    uVar18 = 8;
    if (bVar8) {
      uVar18 = 0;
    }
    uVar17 = 0xc;
    if (bVar8) {
      uVar17 = 8;
    }
    sqlite3VdbeSetNumCols(param_1,uVar10);
    lVar21 = 0;
    do {
      if (*(char *)(*param_1 + 99) == '\0') {
        sqlite3VdbeMemSetStr
                  (param_1[0x14] + lVar21,
                   (long)&sqlite3VdbeMakeReady_azColName_rel +
                   (long)(int)(&sqlite3VdbeMakeReady_azColName_rel)[uVar18],0xffffffffffffffff,1,0);
      }
      uVar18 = uVar18 + 1;
      lVar21 = lVar21 + 0x38;
    } while (uVar18 < uVar17);
  }
  lVar16 = (long)local_64;
  lVar11 = (long)(int)uVar13;
  lVar20 = lVar11 * 0x38;
  lVar15 = uVar25 * 0x38;
  lVar28 = lVar16 * 8;
  uVar18 = uVar29 + lVar11 * -0x38;
  *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfffc;
  lVar21 = lVar20;
  uVar17 = uVar29;
  if (lVar20 <= (long)uVar29) {
    lVar21 = 0;
    uVar17 = uVar18;
  }
  lVar14 = 0;
  if (lVar20 <= (long)uVar29) {
    lVar14 = lVar27 + uVar18;
  }
  uVar29 = uVar17 + uVar25 * -0x38;
  len = lVar26 * 8;
  lVar22 = lVar15;
  uVar18 = uVar17;
  if (lVar15 <= (long)uVar17) {
    lVar22 = 0;
    uVar18 = uVar29;
  }
  lVar1 = 0;
  if (lVar15 <= (long)uVar17) {
    lVar1 = lVar27 + uVar29;
  }
  uVar17 = uVar18 + lVar16 * -8;
  uVar29 = uVar18;
  lVar2 = lVar28;
  if (lVar28 <= (long)uVar18) {
    lVar2 = 0;
    uVar29 = uVar17;
  }
  lVar3 = 0;
  if (lVar28 <= (long)uVar18) {
    lVar3 = lVar27 + uVar17;
  }
  param_1[0xe] = lVar14;
  param_1[0xf] = lVar3;
  uVar4 = len;
  if ((long)len <= (long)uVar29) {
    uVar4 = 0;
  }
  lVar21 = lVar22 + lVar21 + lVar2 + uVar4;
  lVar14 = 0;
  if ((long)len <= (long)uVar29) {
    lVar14 = lVar27 + uVar29 + lVar26 * -8;
  }
  param_1[0x10] = lVar14;
  param_1[0x11] = lVar1;
  if (lVar21 == 0) {
    if (*(char *)(lVar19 + 99) != '\0') goto LAB_0104047c;
  }
  else {
    lVar27 = sqlite3DbMallocRawNN(lVar19,lVar21);
    cVar6 = *(char *)(lVar19 + 99);
    param_1[0x20] = lVar27;
    if (cVar6 != '\0') {
LAB_0104047c:
      *(undefined2 *)(param_1 + 4) = 0;
      param_1[5] = 0;
      goto LAB_01040638;
    }
    lVar14 = param_1[0xe];
    lVar22 = lVar21;
    if (lVar14 == 0) {
      lVar22 = lVar21 + lVar11 * -0x38;
      if (lVar21 < lVar20) {
        lVar14 = 0;
        lVar22 = lVar21;
      }
      else {
        lVar14 = lVar27 + lVar22;
      }
    }
    lVar21 = param_1[0x11];
    param_1[0xe] = lVar14;
    lVar11 = lVar22;
    if (lVar21 == 0) {
      lVar11 = lVar22 + uVar25 * -0x38;
      if (lVar22 < lVar15) {
        lVar21 = 0;
        lVar11 = lVar22;
      }
      else {
        lVar21 = lVar27 + lVar11;
      }
    }
    lVar15 = param_1[0xf];
    param_1[0x11] = lVar21;
    lVar21 = lVar11;
    if (lVar15 == 0) {
      lVar21 = lVar11 + lVar16 * -8;
      if (lVar11 < lVar28) {
        lVar15 = 0;
        lVar21 = lVar11;
      }
      else {
        lVar15 = lVar27 + lVar21;
      }
    }
    lVar11 = param_1[0x10];
    param_1[0xf] = lVar15;
    if (lVar11 == 0) {
      if (lVar21 < (long)len) {
        lVar11 = 0;
      }
      else {
        lVar11 = lVar27 + lVar21 + lVar26 * -8;
      }
    }
    param_1[0x10] = lVar11;
  }
  *(int *)((long)param_1 + 0x2c) = iVar23;
  uVar24 = (uint)sVar7;
  *(short *)(param_1 + 4) = sVar7;
  if (0 < sVar7) {
    lVar27 = param_1[0x11];
    if (uVar24 == 1) {
      lVar21 = lVar27;
    }
    else {
      uVar18 = (ulong)uVar24;
      uVar17 = uVar18 & 0x7ffe;
      uVar29 = uVar18 & 0x7ffe;
      lVar21 = lVar27 + uVar17 * 0x38;
      uVar25 = (ulong)(uVar24 - (int)uVar17);
      plVar12 = (long *)(lVar27 + 0x60);
      do {
        plVar12[-7] = lVar19;
        uVar29 = uVar29 - 2;
        *plVar12 = lVar19;
        *(undefined2 *)(plVar12 + -0xb) = 1;
        *(undefined2 *)(plVar12 + -4) = 1;
        *(undefined4 *)(plVar12 + -8) = 0;
        *(undefined4 *)(plVar12 + -1) = 0;
        plVar12 = plVar12 + 0xe;
      } while (uVar29 != 0);
      if (uVar17 == uVar18) goto LAB_01040594;
    }
    plVar12 = (long *)(lVar21 + 0x28);
    uVar24 = (int)uVar25 + 1;
    do {
      uVar24 = uVar24 - 1;
      *plVar12 = lVar19;
      *(undefined2 *)(plVar12 + -4) = 1;
      *(undefined4 *)(plVar12 + -1) = 0;
      plVar12 = plVar12 + 7;
    } while (1 < uVar24);
  }
LAB_01040594:
  *(uint *)(param_1 + 5) = uVar13;
  if (0 < (int)uVar13) {
    lVar27 = param_1[0xe];
    if (uVar13 == 1) {
      iVar23 = 1;
      lVar21 = lVar27;
    }
    else {
      uVar29 = (ulong)uVar13;
      uVar18 = uVar29 & 0x7ffffffe;
      uVar25 = uVar29 & 0x7ffffffe;
      lVar21 = lVar27 + uVar18 * 0x38;
      iVar23 = uVar13 - (int)uVar18;
      plVar12 = (long *)(lVar27 + 0x60);
      do {
        plVar12[-7] = lVar19;
        uVar25 = uVar25 - 2;
        *plVar12 = lVar19;
        *(undefined2 *)(plVar12 + -0xb) = 0x80;
        *(undefined2 *)(plVar12 + -4) = 0x80;
        *(undefined4 *)(plVar12 + -8) = 0;
        *(undefined4 *)(plVar12 + -1) = 0;
        plVar12 = plVar12 + 0xe;
      } while (uVar25 != 0);
      if (uVar18 == uVar29) goto LAB_01040628;
    }
    plVar12 = (long *)(lVar21 + 0x28);
    uVar13 = iVar23 + 1;
    do {
      uVar13 = uVar13 - 1;
      *plVar12 = lVar19;
      *(undefined2 *)(plVar12 + -4) = 0x80;
      *(undefined4 *)(plVar12 + -1) = 0;
      plVar12 = plVar12 + 7;
    } while (1 < uVar13);
  }
LAB_01040628:
  fastMemset((____u8)param_1[0x10],0,len);
LAB_01040638:
  *(undefined4 *)(param_1 + 7) = 0;
  *(undefined4 *)((long)param_1 + 0x24) = 0x2df20da3;
  *(undefined2 *)((long)param_1 + 0xca) = 0xff02;
  param_1[8] = 0;
  param_1[6] = -0xffffffff;
  *(undefined4 *)(param_1 + 9) = 0;
  param_1[0xb] = 0;
  return;
}

