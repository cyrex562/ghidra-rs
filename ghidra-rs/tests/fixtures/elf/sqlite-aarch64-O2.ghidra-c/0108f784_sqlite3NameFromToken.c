
____u8 sqlite3NameFromToken(undefined8 param_1,undefined8 *param_2)

{
  byte bVar1;
  ____u8 dest;
  ulong uVar2;
  byte bVar3;
  ulong uVar4;
  ____const_u8 src;
  
  if (param_2 == (undefined8 *)0x0) {
    return (____u8)0x0;
  }
  src = (____const_u8)*param_2;
  if (src == (____const_u8)0x0) {
    dest = (____u8)0x0;
  }
  else {
    uVar4 = (ulong)*(uint *)(param_2 + 1);
    dest = (____u8)sqlite3DbMallocRawNN(param_1,uVar4 + 1);
    if (dest != (____u8)0x0) {
      memcpyFast(dest,src,uVar4);
      dest[uVar4] = 0;
      bVar3 = *dest;
      if ((char)sqlite3CtypeMap[bVar3] < '\0') {
        uVar4 = 0;
        bVar1 = 0x5d;
        if (bVar3 != 0x5b) {
          bVar1 = bVar3;
        }
        uVar2 = 1;
        while( true ) {
          bVar3 = dest[(int)uVar2];
          if ((dest[(int)uVar2] == bVar1) &&
             (uVar2 = (long)(int)uVar2 + 1, bVar3 = bVar1, dest[uVar2] != bVar1)) break;
          dest[uVar4] = bVar3;
          uVar4 = uVar4 + 1;
          uVar2 = (ulong)((int)uVar2 + 1);
        }
        dest[uVar4 & 0xffffffff] = 0;
      }
    }
  }
  return dest;
}

