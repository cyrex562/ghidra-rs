
void groupConcatInverse(long param_1,undefined8 param_2,long *param_3)

{
  int iVar1;
  ushort uVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  int *piVar6;
  ____u8 dest;
  long lVar7;
  
  if ((1L << ((ulong)*(ushort *)(*param_3 + 8) & 0x3f) & 0xaaaaaaaaaaaaaaaaU) != 0) {
    return;
  }
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    lVar5 = createAggContext(param_1,0x30);
  }
  else {
    lVar5 = *(long *)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if (lVar5 == 0) {
    return;
  }
  piVar6 = (int *)*param_3;
  uVar2 = *(ushort *)(piVar6 + 2);
  if (((uVar2 ^ 0xffff) & 0x202) == 0) {
    if (((uVar2 & 1) != 0) || (*(char *)((long)piVar6 + 10) == '\x01')) goto LAB_010ec7b8;
  }
  else if ((uVar2 & 1) != 0) goto LAB_010ec7b8;
  valueToText(piVar6,1);
  piVar6 = (int *)*param_3;
LAB_010ec7b8:
  uVar2 = *(ushort *)(piVar6 + 2);
  if (((uVar2 >> 1 & 1) == 0) || (*(char *)((long)piVar6 + 10) != '\x01')) {
    if ((uVar2 >> 4 & 1) == 0) {
      if ((uVar2 & 1) == 0) {
        iVar4 = valueBytes(piVar6,1);
      }
      else {
        iVar4 = 0;
      }
    }
    else {
      iVar4 = piVar6[3];
      if ((uVar2 >> 0xe & 1) != 0) {
        iVar4 = *piVar6 + iVar4;
      }
    }
  }
  else {
    iVar4 = piVar6[3];
  }
  iVar1 = *(int *)(lVar5 + 0x20);
  dest = *(____u8 *)(lVar5 + 0x28);
  *(int *)(lVar5 + 0x20) = iVar1 + -1;
  if (dest == (____u8)0x0) {
    iVar4 = *(int *)(lVar5 + 0x24) + iVar4;
  }
  else if (1 < iVar1) {
    iVar4 = *(int *)dest + iVar4;
    memmoveFast(dest,dest + 4,(ulong)(iVar1 - 2) << 2);
  }
  uVar3 = *(int *)(lVar5 + 0x18) - iVar4;
  if (uVar3 == 0 || *(int *)(lVar5 + 0x18) < iVar4) {
    *(undefined4 *)(lVar5 + 0x18) = 0;
  }
  else {
    *(uint *)(lVar5 + 0x18) = uVar3;
    memmoveFast(*(____u8 *)(lVar5 + 8),*(____u8 *)(lVar5 + 8) + iVar4,(ulong)uVar3);
    if (*(int *)(lVar5 + 0x18) != 0) {
      return;
    }
  }
  lVar7 = *(long *)(lVar5 + 0x28);
  *(undefined4 *)(lVar5 + 0x14) = 0;
  if (lVar7 != 0) {
    if (sqlite3Config != 0) {
      iVar4 = (*DAT_01118580)(lVar7);
      sqlite3Stat = sqlite3Stat - iVar4;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar7);
  }
  *(undefined8 *)(lVar5 + 0x28) = 0;
  return;
}

