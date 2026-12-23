
void sqlite3ExprListSetSpan(undefined8 *param_1,int *param_2,long param_3,int param_4)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  ____u8 dest;
  int iVar4;
  ulong uVar5;
  ____const_u8 src;
  usize len;
  
  if ((param_2 != (int *)0x0) && (iVar2 = *param_2, *(long *)(param_2 + (long)iVar2 * 6 + -2) == 0))
  {
    src = (____const_u8)(param_3 + -1);
    uVar5 = (ulong)((param_4 - (int)param_3) + 1);
    do {
      src = src + 1;
      uVar3 = (int)uVar5 - 1;
      uVar5 = (ulong)uVar3;
    } while ((sqlite3CtypeMap[*src] & 1) != 0);
    if (0 < (int)uVar3) {
      do {
        if ((sqlite3CtypeMap[src[uVar5 - 1]] & 1) == 0) goto LAB_0108f020;
        iVar4 = (int)uVar5;
        uVar3 = iVar4 - 1;
        uVar5 = (ulong)uVar3;
      } while (uVar3 != 0 && 0 < iVar4);
      uVar5 = 0;
    }
LAB_0108f020:
    len = (usize)(int)uVar5;
    dest = (____u8)sqlite3DbMallocRawNN(*param_1,len + 1);
    if (dest != (____u8)0x0) {
      memcpyFast(dest,src,len);
      dest[len] = 0;
    }
    bVar1 = *(byte *)((long)param_2 + (long)iVar2 * 0x18 + 1);
    *(____u8 *)(param_2 + (long)iVar2 * 6 + -2) = dest;
    *(byte *)((long)param_2 + (long)iVar2 * 0x18 + 1) = bVar1 & 0xfc | 1;
  }
  return;
}

