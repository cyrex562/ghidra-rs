
int whereClauseInsert(undefined8 *param_1,long param_2,ushort param_3)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  ____u8 dest;
  ulong uVar4;
  long *plVar5;
  undefined8 uVar6;
  short sVar7;
  ulong uVar8;
  long lVar9;
  ____const_u8 src;
  
  iVar2 = *(int *)((long)param_1 + 0x14);
  if (*(int *)(param_1 + 3) <= iVar2) {
    src = (____const_u8)param_1[4];
    lVar9 = **(long **)*param_1;
    dest = (____u8)sqlite3DbMallocRawNN(lVar9,(long)*(int *)(param_1 + 3) * 0x70);
    param_1[4] = dest;
    if (dest == (____u8)0x0) {
      if ((param_2 != 0) && ((param_3 & 1) != 0)) {
        sqlite3ExprDeleteNN(lVar9,param_2);
      }
      param_1[4] = src;
      return 0;
    }
    memcpyFast(dest,src,(long)*(int *)((long)param_1 + 0x14) * 0x38);
    if ((src == (____const_u8)(param_1 + 5)) || (src == (____const_u8)0x0)) {
LAB_010c887c:
      uVar4 = param_1[4];
      if (lVar9 != 0) goto LAB_010c8884;
LAB_010c88a8:
      uVar3 = (*DAT_01118580)();
    }
    else {
      if (lVar9 == 0) {
LAB_010c8830:
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(src);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(src);
        goto LAB_010c887c;
      }
      if (*(long *)(lVar9 + 0x2f8) == 0) {
        if (*(____const_u8 *)(lVar9 + 0x1e8) <= src) goto LAB_010c8830;
        if (src < *(____const_u8 *)(lVar9 + 0x1d8)) {
          if (src < *(____const_u8 *)(lVar9 + 0x1e0)) goto LAB_010c8830;
          uVar6 = *(undefined8 *)(lVar9 + 0x1c0);
          uVar4 = param_1[4];
          *(____const_u8 *)(lVar9 + 0x1c0) = src;
          *(undefined8 *)src = uVar6;
        }
        else {
          uVar6 = *(undefined8 *)(lVar9 + 0x1d0);
          uVar4 = param_1[4];
          *(____const_u8 *)(lVar9 + 0x1d0) = src;
          *(undefined8 *)src = uVar6;
        }
      }
      else {
        measureAllocationSize(lVar9,src);
        uVar4 = param_1[4];
      }
LAB_010c8884:
      if (*(ulong *)(lVar9 + 0x1e8) <= uVar4) goto LAB_010c88a8;
      if (uVar4 < *(ulong *)(lVar9 + 0x1d8)) {
        if (uVar4 < *(ulong *)(lVar9 + 0x1e0)) goto LAB_010c88a8;
        uVar3 = (uint)*(ushort *)(lVar9 + 0x19e);
      }
      else {
        uVar3 = 0x80;
      }
    }
    iVar2 = *(int *)((long)param_1 + 0x14);
    *(int *)(param_1 + 3) = (int)((ulong)(long)(int)uVar3 / 0x38);
  }
  plVar5 = (long *)(param_1[4] + (long)iVar2 * 0x38);
  *(int *)((long)param_1 + 0x14) = iVar2 + 1;
  if (param_2 == 0) {
    *(undefined2 *)(plVar5 + 2) = 1;
    goto LAB_010c89c8;
  }
  if ((*(byte *)(param_2 + 6) >> 2 & 1) == 0) {
    sVar7 = 1;
  }
  else {
    uVar3 = *(uint *)(param_2 + 0x2c);
    uVar4 = (ulong)(int)uVar3;
    if (uVar3 < 8) {
      if (uVar3 < 2) {
        sVar7 = -0x10e;
        goto LAB_010c898c;
      }
      sVar7 = 0x28;
      do {
        bVar1 = uVar4 < 4;
        uVar4 = uVar4 << 1;
        sVar7 = sVar7 + -10;
      } while (bVar1);
    }
    else {
      sVar7 = 0x28;
      uVar8 = uVar4;
      if (0xff < uVar3) {
        do {
          uVar4 = uVar8 >> 4;
          sVar7 = sVar7 + 0x28;
          bVar1 = 0xfff < uVar8;
          uVar8 = uVar4;
        } while (bVar1);
      }
      uVar8 = uVar4;
      if (0xf < uVar4) {
        do {
          uVar4 = uVar8 >> 1;
          sVar7 = sVar7 + 10;
          bVar1 = 0x1f < uVar8;
          uVar8 = uVar4;
        } while (bVar1);
      }
    }
    sVar7 = sVar7 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar4 & 7) * 2 + 0x20) + -0x118
    ;
  }
LAB_010c898c:
  *(short *)(plVar5 + 2) = sVar7;
  do {
    while( true ) {
      if ((*(uint *)(param_2 + 4) & 0x41000) == 0) goto LAB_010c89c8;
      if ((*(uint *)(param_2 + 4) >> 0x12 & 1) == 0) break;
      param_2 = *(long *)(*(long *)(param_2 + 0x20) + 8);
      if (param_2 == 0) goto LAB_010c89c8;
    }
    param_2 = *(long *)(param_2 + 0x10);
  } while (param_2 != 0);
LAB_010c89c8:
  *(ushort *)((long)plVar5 + 0x12) = param_3;
  *plVar5 = param_2;
  plVar5[1] = (long)param_1;
  *(undefined4 *)((long)plVar5 + 0x34) = 0;
  *(undefined8 *)((long)plVar5 + 0x1c) = 0;
  *(undefined8 *)((long)plVar5 + 0x14) = 0;
  *(undefined8 *)((long)plVar5 + 0x2c) = 0;
  *(undefined8 *)((long)plVar5 + 0x24) = 0;
  return iVar2;
}

