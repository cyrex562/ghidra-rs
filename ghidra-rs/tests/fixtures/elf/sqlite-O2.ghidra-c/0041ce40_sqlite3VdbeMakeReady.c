
void sqlite3VdbeMakeReady(long *param_1,long param_2)

{
  uint uVar1;
  byte bVar2;
  byte bVar3;
  short sVar4;
  ushort uVar5;
  int iVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  int iVar11;
  long lVar12;
  size_t __n;
  long lVar13;
  long lVar14;
  long lVar15;
  long lVar16;
  int iVar17;
  long lVar18;
  long lVar19;
  long lVar20;
  long in_FS_OFFSET;
  bool bVar21;
  uint local_7c;
  int local_44;
  long local_40;
  
  sVar4 = *(short *)(param_2 + 0x108);
  local_44 = *(int *)(param_2 + 0x80);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar7 = *param_1;
  iVar6 = *(int *)(param_2 + 0x34);
  iVar11 = *(int *)(param_2 + 0x38);
  param_1[0x17] = *(long *)(param_2 + 0x120);
  iVar11 = iVar11 + iVar6;
  *(undefined8 *)(param_2 + 0x120) = 0;
  iVar17 = *(int *)(param_2 + 0x3c);
  uVar1 = ((uint)(0 < iVar11) & (uint)CONCAT71((int7)((ulong)param_2 >> 8),iVar6 == 0)) + iVar11;
  lVar20 = param_1[0x13];
  lVar19 = (long)((int)lVar20 * 0x18) + param_1[0x12];
  resolveP2Values(param_1,&local_44);
  lVar20 = (long)(int)(iVar17 + (int)lVar20 * -0x18 & 0xfffffff8);
  bVar21 = false;
  if (*(char *)(param_2 + 0x20) != '\0') {
    bVar21 = *(char *)(param_2 + 0x21) != '\0';
  }
  bVar2 = *(byte *)((long)param_1 + 0xce);
  *(byte *)((long)param_1 + 0xce) = bVar2 & 0xbf | bVar21 << 6;
  bVar3 = *(byte *)(param_2 + 0x10b);
  local_7c = uVar1;
  if (bVar3 != 0) {
    lVar13 = *param_1;
    local_7c = 10;
    if (9 < (int)uVar1) {
      local_7c = uVar1;
    }
    uVar5 = *(ushort *)(param_1 + 0x19);
    *(byte *)((long)param_1 + 0xce) = bVar2 & 0xb3 | bVar21 << 6 | (bVar3 & 3) << 2;
    if (bVar3 == 2) {
      if (((uVar5 != 0) && (param_1[0x14] != 0)) &&
         (releaseMemArray_part_0(param_1[0x14],(uint)uVar5 * 2), param_1[0x14] != 0)) {
        sqlite3DbFreeNN(lVar13);
      }
      *(undefined2 *)(param_1 + 0x19) = 4;
      lVar8 = sqlite3DbMallocRawNN();
      param_1[0x14] = lVar8;
      if (lVar8 != 0) {
        lVar14 = lVar8;
        do {
          *(long *)(lVar14 + 0x28) = lVar13;
          lVar9 = lVar14 + 0x38;
          *(undefined2 *)(lVar14 + 8) = 1;
          *(undefined4 *)(lVar14 + 0x20) = 0;
          lVar14 = lVar9;
        } while (lVar9 != lVar8 + 0x1c0);
      }
      iVar11 = 0xc;
      iVar17 = 8;
    }
    else {
      if (((uVar5 != 0) && (param_1[0x14] != 0)) &&
         (releaseMemArray_part_0(param_1[0x14],(uint)uVar5 * 2), param_1[0x14] != 0)) {
        sqlite3DbFreeNN(lVar13);
      }
      *(undefined2 *)(param_1 + 0x19) = 8;
      lVar8 = sqlite3DbMallocRawNN();
      param_1[0x14] = lVar8;
      if (lVar8 != 0) {
        lVar14 = lVar8;
        do {
          *(long *)(lVar14 + 0x28) = lVar13;
          lVar9 = lVar14 + 0x38;
          *(undefined2 *)(lVar14 + 8) = 1;
          *(undefined4 *)(lVar14 + 0x20) = 0;
          lVar14 = lVar9;
        } while (lVar9 != lVar8 + 0x380);
      }
      iVar11 = 8;
      iVar17 = 0;
    }
    lVar13 = (long)iVar17;
    lVar8 = 0;
    do {
      if (*(char *)(*param_1 + 99) == '\0') {
        sqlite3VdbeMemSetStr(param_1[0x14] + lVar8,(&azColName_64)[lVar13],0xffffffffffffffff,1,0);
      }
      lVar13 = lVar13 + 1;
      lVar8 = lVar8 + 0x38;
    } while ((int)lVar13 < iVar11);
  }
  lVar13 = (long)(int)local_7c;
  *(byte *)((long)param_1 + 0xce) = *(byte *)((long)param_1 + 0xce) & 0xfc;
  lVar8 = lVar13 * 0x38;
  if (lVar20 < lVar8) {
    lVar9 = 0;
    lVar14 = lVar8;
  }
  else {
    lVar20 = lVar20 + lVar13 * -0x38;
    lVar9 = lVar19 + lVar20;
    lVar14 = 0;
  }
  lVar18 = (long)sVar4;
  param_1[0xe] = lVar9;
  lVar9 = lVar18 * 0x38;
  if (lVar20 < lVar9) {
    lVar14 = lVar14 + lVar9;
    lVar10 = 0;
  }
  else {
    lVar20 = lVar20 + lVar18 * -0x38;
    lVar10 = lVar19 + lVar20;
  }
  lVar15 = (long)local_44;
  param_1[0x11] = lVar10;
  lVar16 = lVar15 * 8;
  if (lVar20 < lVar16) {
    lVar14 = lVar14 + lVar16;
    lVar12 = 0;
  }
  else {
    lVar20 = lVar20 + lVar15 * -8;
    lVar12 = lVar19 + lVar20;
  }
  param_1[0xf] = lVar12;
  lVar12 = (long)iVar6;
  __n = lVar12 * 8;
  if (lVar20 < (long)__n) {
    lVar14 = lVar14 + __n;
    lVar19 = 0;
  }
  else {
    lVar19 = lVar19 + lVar20 + lVar12 * -8;
  }
  param_1[0x10] = lVar19;
  if (lVar14 == 0) {
    if (*(char *)(lVar7 + 99) == '\0') {
LAB_0041d1d2:
      *(int *)((long)param_1 + 0x2c) = iVar6;
      *(short *)(param_1 + 4) = sVar4;
      if (0 < sVar4) {
        lVar20 = lVar10;
        do {
          *(long *)(lVar20 + 0x28) = lVar7;
          lVar19 = lVar20 + 0x38;
          *(undefined2 *)(lVar20 + 8) = 1;
          *(undefined4 *)(lVar20 + 0x20) = 0;
          lVar20 = lVar19;
        } while (lVar19 != (ulong)(uint)(int)sVar4 * 0x38 + lVar10);
      }
      *(uint *)(param_1 + 5) = local_7c;
      if (0 < (int)local_7c) {
        lVar20 = param_1[0xe];
        lVar19 = lVar20;
        do {
          *(long *)(lVar19 + 0x28) = lVar7;
          lVar13 = lVar19 + 0x38;
          *(undefined2 *)(lVar19 + 8) = 0x80;
          *(undefined4 *)(lVar19 + 0x20) = 0;
          lVar19 = lVar13;
        } while (lVar13 != (ulong)local_7c * 0x38 + lVar20);
      }
      memset((void *)param_1[0x10],0,__n);
      goto LAB_0041d0d3;
    }
  }
  else {
    lVar20 = sqlite3DbMallocRawNN(lVar7);
    param_1[0x20] = lVar20;
    if (*(char *)(lVar7 + 99) == '\0') {
      lVar19 = param_1[0xe];
      if ((lVar19 == 0) && (lVar8 <= lVar14)) {
        lVar14 = lVar14 + lVar13 * -0x38;
        lVar19 = lVar20 + lVar14;
      }
      param_1[0xe] = lVar19;
      lVar10 = param_1[0x11];
      if ((lVar10 == 0) && (lVar9 <= lVar14)) {
        lVar14 = lVar14 + lVar18 * -0x38;
        lVar10 = lVar20 + lVar14;
      }
      lVar19 = param_1[0xf];
      param_1[0x11] = lVar10;
      if ((lVar19 == 0) && (lVar16 <= lVar14)) {
        lVar14 = lVar14 + lVar15 * -8;
        lVar19 = lVar20 + lVar14;
      }
      lVar13 = param_1[0x10];
      param_1[0xf] = lVar19;
      if ((lVar13 == 0) && ((long)__n <= lVar14)) {
        lVar13 = lVar20 + lVar14 + lVar12 * -8;
      }
      param_1[0x10] = lVar13;
      goto LAB_0041d1d2;
    }
  }
  param_1[5] = 0;
  *(undefined2 *)(param_1 + 4) = 0;
LAB_0041d0d3:
  *(undefined4 *)((long)param_1 + 0x24) = 0x2df20da3;
  param_1[8] = 0;
  *(undefined8 *)((long)param_1 + 0x34) = 0xffffffff;
  *(undefined4 *)(param_1 + 6) = 1;
  *(undefined2 *)((long)param_1 + 0xca) = 0xff02;
  *(undefined4 *)(param_1 + 9) = 0;
  param_1[0xb] = 0;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

