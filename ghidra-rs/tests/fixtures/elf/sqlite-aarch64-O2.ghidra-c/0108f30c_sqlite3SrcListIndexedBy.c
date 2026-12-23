
void sqlite3SrcListIndexedBy(undefined8 *param_1,int *param_2,undefined8 *param_3)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  ____u8 dest;
  ulong uVar4;
  ulong uVar5;
  byte bVar6;
  usize len;
  ____const_u8 src;
  
  if (param_2 == (int *)0x0) {
    return;
  }
  uVar2 = *(uint *)(param_3 + 1);
  len = (usize)uVar2;
  if (uVar2 == 0) {
    return;
  }
  iVar3 = *param_2;
  src = (____const_u8)*param_3;
  if (uVar2 == 1) {
    len = 1;
    if (src == (____const_u8)0x0) goto LAB_0108f3e8;
LAB_0108f350:
    dest = (____u8)sqlite3DbMallocRawNN(*param_1,len + 1);
    if (dest != (____u8)0x0) {
      memcpyFast(dest,src,len);
      dest[len] = 0;
      bVar6 = *dest;
      if ((char)sqlite3CtypeMap[bVar6] < '\0') {
        uVar4 = 0;
        bVar1 = 0x5d;
        if (bVar6 != 0x5b) {
          bVar1 = bVar6;
        }
        uVar5 = 1;
        while( true ) {
          bVar6 = dest[(int)uVar5];
          if ((dest[(int)uVar5] == bVar1) &&
             (uVar5 = (long)(int)uVar5 + 1, bVar6 = bVar1, dest[uVar5] != bVar1)) break;
          dest[uVar4] = bVar6;
          uVar4 = uVar4 + 1;
          uVar5 = (ulong)((int)uVar5 + 1);
        }
        dest[uVar4 & 0xffffffff] = 0;
      }
    }
  }
  else {
    if (src != (____const_u8)0x0) goto LAB_0108f350;
    dest = (____u8)0x0;
  }
  len = 2;
  *(____u8 *)(param_2 + (long)iVar3 * 0x1c + -2) = dest;
LAB_0108f3e8:
  *(ushort *)((long)param_2 + (long)iVar3 * 0x70 + -0x2b) =
       *(ushort *)((long)param_2 + (long)iVar3 * 0x70 + -0x2b) | (ushort)len;
  return;
}

