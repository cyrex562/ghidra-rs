
bool sqlite3GetUInt32(byte *param_1,undefined4 *param_2)

{
  byte bVar1;
  ulong uVar2;
  undefined4 uVar3;
  ulong uVar4;
  
  uVar2 = (ulong)*param_1;
  if ((sqlite3CtypeMap[uVar2] & 4) != 0) {
    uVar4 = 0;
    while( true ) {
      param_1 = param_1 + 1;
      uVar4 = (long)(char)uVar2 + -0x30 + uVar4 * 10;
      if (0x100000000 < uVar4) break;
      bVar1 = *param_1;
      uVar2 = (ulong)bVar1;
      if ((sqlite3CtypeMap[uVar2] & 4) == 0) {
        uVar3 = (undefined4)uVar4;
        if (bVar1 != 0) {
          uVar3 = 0;
        }
        *param_2 = uVar3;
        return bVar1 == 0;
      }
    }
  }
  *param_2 = 0;
  return false;
}

