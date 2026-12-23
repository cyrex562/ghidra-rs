
ulong sqlite3FindDb(long param_1,undefined8 *param_2)

{
  byte bVar1;
  int iVar2;
  ____u8 dest;
  undefined8 *puVar3;
  undefined8 uVar4;
  ulong uVar5;
  byte bVar6;
  byte *pbVar7;
  byte *pbVar8;
  ulong uVar9;
  ____const_u8 src;
  
  if (param_2 == (undefined8 *)0x0) {
    return 0xffffffff;
  }
  src = (____const_u8)*param_2;
  if (src == (____const_u8)0x0) {
    return 0xffffffff;
  }
  uVar9 = (ulong)*(uint *)(param_2 + 1);
  dest = (____u8)sqlite3DbMallocRawNN(param_1,uVar9 + 1);
  if (dest == (____u8)0x0) {
    return 0xffffffff;
  }
  memcpyFast(dest,src,uVar9);
  dest[uVar9] = 0;
  bVar6 = *dest;
  if ((char)sqlite3CtypeMap[bVar6] < '\0') {
    uVar9 = 0;
    bVar1 = 0x5d;
    if (bVar6 != 0x5b) {
      bVar1 = bVar6;
    }
    uVar5 = 1;
    while( true ) {
      bVar6 = dest[(int)uVar5];
      if ((dest[(int)uVar5] == bVar1) &&
         (uVar5 = (long)(int)uVar5 + 1, bVar6 = bVar1, dest[uVar5] != bVar1)) break;
      dest[uVar9] = bVar6;
      uVar9 = uVar9 + 1;
      uVar5 = (ulong)((int)uVar5 + 1);
    }
    dest[uVar9 & 0xffffffff] = 0;
  }
  uVar9 = (ulong)(*(int *)(param_1 + 0x28) - 1);
  if (0 < *(int *)(param_1 + 0x28)) {
    puVar3 = (undefined8 *)(*(long *)(param_1 + 0x20) + uVar9 * 0x20);
    do {
      pbVar7 = (byte *)*puVar3;
      if (pbVar7 != (byte *)0x0) {
        pbVar8 = dest;
        do {
          bVar6 = *pbVar7;
          if (bVar6 == *pbVar8) {
            if (bVar6 == 0) goto joined_r0x010aaee8;
          }
          else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar8]) break;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
        } while( true );
      }
      iVar2 = (int)uVar9;
      if (iVar2 == 0) {
        pbVar7 = &DAT_01002ed9;
        pbVar8 = dest;
        do {
          bVar6 = *pbVar7;
          if (bVar6 == *pbVar8) {
            if (bVar6 == 0) {
              uVar9 = 0;
              goto joined_r0x010aaee8;
            }
          }
          else if (sqlite3UpperToLower[bVar6] != sqlite3UpperToLower[*pbVar8]) break;
          pbVar7 = pbVar7 + 1;
          pbVar8 = pbVar8 + 1;
        } while( true );
      }
      uVar9 = (ulong)(iVar2 - 1);
      puVar3 = puVar3 + -4;
    } while (0 < iVar2);
    uVar9 = 0xffffffff;
joined_r0x010aaee8:
    if (param_1 == 0) goto LAB_010aaf3c;
  }
  if (*(long *)(param_1 + 0x2f8) != 0) {
    measureAllocationSize(param_1,dest);
    return uVar9;
  }
  if (dest < *(____u8 *)(param_1 + 0x1e8)) {
    if (*(____u8 *)(param_1 + 0x1d8) <= dest) {
      uVar4 = *(undefined8 *)(param_1 + 0x1d0);
      *(____u8 *)(param_1 + 0x1d0) = dest;
      *(undefined8 *)dest = uVar4;
      return uVar9;
    }
    if (*(____u8 *)(param_1 + 0x1e0) <= dest) {
      uVar4 = *(undefined8 *)(param_1 + 0x1c0);
      *(____u8 *)(param_1 + 0x1c0) = dest;
      *(undefined8 *)dest = uVar4;
      return uVar9;
    }
  }
LAB_010aaf3c:
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(dest);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(dest);
  return uVar9;
}

