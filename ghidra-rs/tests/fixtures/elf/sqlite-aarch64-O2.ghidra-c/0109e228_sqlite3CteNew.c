
undefined8 *
sqlite3CteNew(long *param_1,undefined8 *param_2,long param_3,long param_4,undefined1 param_5)

{
  byte bVar1;
  undefined8 *puVar2;
  ____u8 dest;
  ulong uVar3;
  byte bVar4;
  long lVar5;
  ulong uVar6;
  ____const_u8 src;
  
  lVar5 = *param_1;
  if (lVar5 == 0) {
    puVar2 = (undefined8 *)sqlite3Malloc(0x30);
  }
  else {
    puVar2 = (undefined8 *)sqlite3DbMallocRawNN(lVar5,0x30);
  }
  if (puVar2 != (undefined8 *)0x0) {
    puVar2[3] = 0;
    puVar2[2] = 0;
    puVar2[5] = 0;
    puVar2[4] = 0;
    puVar2[1] = 0;
    *puVar2 = 0;
  }
  if (*(char *)(lVar5 + 99) == '\0') {
    puVar2[1] = param_3;
    puVar2[2] = param_4;
    if ((param_2 == (undefined8 *)0x0) || (src = (____const_u8)*param_2, src == (____const_u8)0x0))
    {
      dest = (____u8)0x0;
    }
    else {
      uVar6 = (ulong)*(uint *)(param_2 + 1);
      dest = (____u8)sqlite3DbMallocRawNN(*param_1,uVar6 + 1);
      if (dest != (____u8)0x0) {
        memcpyFast(dest,src,uVar6);
        dest[uVar6] = 0;
        bVar4 = *dest;
        if ((char)sqlite3CtypeMap[bVar4] < '\0') {
          uVar6 = 0;
          bVar1 = 0x5d;
          if (bVar4 != 0x5b) {
            bVar1 = bVar4;
          }
          uVar3 = 1;
          while( true ) {
            bVar4 = dest[(int)uVar3];
            if ((dest[(int)uVar3] == bVar1) &&
               (uVar3 = (long)(int)uVar3 + 1, bVar4 = bVar1, dest[uVar3] != bVar1)) break;
            dest[uVar6] = bVar4;
            uVar6 = uVar6 + 1;
            uVar3 = (ulong)((int)uVar3 + 1);
          }
          dest[uVar6 & 0xffffffff] = 0;
        }
      }
    }
    *puVar2 = dest;
    *(undefined1 *)(puVar2 + 5) = param_5;
  }
  else {
    if (param_3 != 0) {
      exprListDeleteNN(lVar5,param_3);
    }
    if (param_4 != 0) {
      clearSelect(lVar5,param_4,1);
    }
  }
  return puVar2;
}

