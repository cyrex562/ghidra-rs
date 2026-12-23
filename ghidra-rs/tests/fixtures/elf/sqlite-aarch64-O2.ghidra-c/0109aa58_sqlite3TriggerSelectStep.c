
undefined2 * sqlite3TriggerSelectStep(long param_1,long param_2,long param_3,int param_4)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  undefined2 *puVar4;
  ____u8 dest;
  int iVar5;
  ulong uVar6;
  ____const_u8 src;
  usize len;
  
  if (param_1 == 0) {
    puVar4 = (undefined2 *)sqlite3Malloc(0x60);
  }
  else {
    puVar4 = (undefined2 *)sqlite3DbMallocRawNN(param_1,0x60);
  }
  if (puVar4 == (undefined2 *)0x0) {
    if (param_2 != 0) {
      clearSelect(param_1,param_2,1);
    }
  }
  else {
    *puVar4 = 0xb89;
    src = (____const_u8)(param_3 + -1);
    uVar6 = (ulong)((param_4 - (int)param_3) + 1);
    *(undefined8 *)(puVar4 + 0xd) = 0;
    *(undefined8 *)(puVar4 + 9) = 0;
    *(undefined8 *)(puVar4 + 5) = 0;
    *(undefined8 *)(puVar4 + 1) = 0;
    *(undefined8 *)(puVar4 + 0x2c) = 0;
    *(undefined8 *)(puVar4 + 0x28) = 0;
    *(undefined8 *)(puVar4 + 0x25) = 0;
    *(undefined8 *)(puVar4 + 0x21) = 0;
    *(undefined8 *)(puVar4 + 0x1d) = 0;
    *(undefined8 *)(puVar4 + 0x19) = 0;
    *(undefined8 *)(puVar4 + 0x15) = 0;
    *(undefined8 *)(puVar4 + 0x11) = 0;
    *(long *)(puVar4 + 8) = param_2;
    do {
      src = src + 1;
      uVar2 = (int)uVar6 - 1;
      uVar6 = (ulong)uVar2;
    } while ((sqlite3CtypeMap[*src] & 1) != 0);
    if (0 < (int)uVar2) {
      do {
        if ((sqlite3CtypeMap[src[uVar6 - 1]] & 1) == 0) goto LAB_0109ab04;
        iVar5 = (int)uVar6;
        uVar2 = iVar5 - 1;
        uVar6 = (ulong)uVar2;
      } while (uVar2 != 0 && 0 < iVar5);
      uVar6 = 0;
    }
LAB_0109ab04:
    len = (usize)(int)uVar6;
    dest = (____u8)sqlite3DbMallocRawNN(param_1,len + 1);
    if (dest != (____u8)0x0) {
      memcpyFast(dest,src,len);
      dest[len] = 0;
      bVar1 = *dest;
      pbVar3 = dest;
      while (bVar1 != 0) {
        if ((sqlite3CtypeMap[bVar1] & 1) != 0) {
          *pbVar3 = 0x20;
        }
        bVar1 = pbVar3[1];
        pbVar3 = pbVar3 + 1;
      }
    }
    *(____u8 *)(puVar4 + 0x24) = dest;
  }
  return puVar4;
}

