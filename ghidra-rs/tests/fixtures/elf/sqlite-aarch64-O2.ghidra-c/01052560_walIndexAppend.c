
ulong walIndexAppend(long param_1,uint param_2,int param_3)

{
  ____u8 dest;
  int iVar1;
  int iVar2;
  long lVar3;
  bool bVar4;
  int iVar5;
  uint uVar6;
  ulong uVar7;
  long lVar8;
  long lVar9;
  int iVar10;
  int iVar11;
  ulong uVar12;
  long lVar13;
  long local_88;
  int local_80;
  long local_70 [2];
  
  uVar7 = (ulong)(param_2 + 0x1000) + 0xffffffff021;
  uVar12 = uVar7 >> 0xc;
  iVar10 = (int)uVar12;
  if ((iVar10 < *(int *)(param_1 + 0x28)) &&
     (lVar13 = *(long *)(*(long *)(param_1 + 0x30) +
                        (-(uVar7 >> 0x2b & 1) & 0xfffffff800000000 | (uVar12 & 0xffffffff) << 3)),
     lVar13 != 0)) {
    uVar7 = 0;
    local_88 = lVar13;
  }
  else {
    uVar7 = walIndexPageRealloc(param_1,uVar12 & 0xffffffff,&local_88);
    if (local_88 == 0) {
      uVar6 = (uint)uVar7;
      if (uVar6 < 2) {
        uVar6 = 1;
      }
      return (ulong)uVar6;
    }
  }
  iVar1 = 0;
  if (iVar10 != 0) {
    iVar1 = iVar10 * 0x1000 + -0x22;
  }
  lVar13 = 0x88;
  if (iVar10 != 0) {
    lVar13 = 0;
  }
  if ((int)uVar7 != 0) {
    return uVar7;
  }
  iVar10 = param_2 - iVar1;
  dest = (____u8)(local_88 + lVar13);
  local_80 = iVar1;
  if (iVar10 == 1) {
    fastMemset(dest,0,0x8000 - lVar13);
  }
  lVar13 = local_88 + 0x4000;
  if ((*(int *)(dest + (long)iVar10 * 4 + -4) != 0) &&
     (iVar5 = *(int *)(param_1 + 0x58), iVar5 != 0)) {
    uVar7 = (ulong)(iVar5 + 0x1000) + 0xffffffff021;
    uVar12 = uVar7 >> 0xc;
    iVar11 = (int)uVar12;
    if ((*(int *)(param_1 + 0x28) <= iVar11) ||
       (lVar8 = *(long *)(*(long *)(param_1 + 0x30) +
                         (-(uVar7 >> 0x2b & 1) & 0xfffffff800000000 | (uVar12 & 0xffffffff) << 3)),
       lVar8 == 0)) {
      iVar5 = walIndexPageRealloc(param_1,uVar12 & 0xffffffff,local_70);
      if ((local_70[0] == 0) || (iVar5 != 0)) goto LAB_01052700;
      iVar5 = *(int *)(param_1 + 0x58);
      lVar8 = local_70[0];
    }
    lVar3 = 0x88;
    if (iVar11 != 0) {
      lVar3 = 0;
    }
    lVar9 = 0;
    iVar2 = 0;
    if (iVar11 != 0) {
      iVar2 = iVar11 * 0x1000 + -0x22;
    }
    do {
      if (iVar5 - iVar2 < (int)(uint)*(ushort *)(lVar8 + 0x4000 + lVar9)) {
        *(undefined2 *)(lVar8 + 0x4000 + lVar9) = 0;
      }
      lVar9 = lVar9 + 2;
    } while (lVar9 != 0x4000);
    lVar3 = lVar3 + (long)(iVar5 - iVar2) * 4;
    fastMemset((____u8)(lVar8 + lVar3),0,(long)(0x4000 - (int)lVar3));
  }
LAB_01052700:
  uVar7 = (ulong)(param_3 * 0x17f & 0x1fff);
  if (*(short *)(lVar13 + uVar7 * 2) != 0) {
    uVar6 = ~param_2 + iVar1;
    do {
      bVar4 = 0xfffffffe < uVar6;
      uVar6 = uVar6 + 1;
      if (bVar4) {
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xf069,&DAT_01004379);
        return 0xb;
      }
      uVar7 = (ulong)((int)uVar7 + 1U & 0x1fff);
    } while (*(short *)(lVar13 + uVar7 * 2) != 0);
  }
  *(int *)(dest + (long)iVar10 * 4 + -4) = param_3;
  *(short *)(lVar13 + uVar7 * 2) = (short)iVar10;
  return 0;
}

