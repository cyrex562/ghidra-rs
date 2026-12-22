
void sqlite3DequoteToken(long *param_1)

{
  uint uVar1;
  byte *pbVar2;
  byte *pbVar3;
  
  uVar1 = *(uint *)(param_1 + 1);
  if ((uVar1 < 2) || (pbVar2 = (byte *)*param_1, -1 < (char)sqlite3CtypeMap[*pbVar2])) {
    return;
  }
  if (uVar1 != 2) {
    pbVar3 = pbVar2 + 1;
    do {
      if ((char)sqlite3CtypeMap[*pbVar3] < '\0') {
        return;
      }
      pbVar3 = pbVar3 + 1;
    } while (pbVar2 + (ulong)(uVar1 - 3) + 2 != pbVar3);
  }
  *param_1 = (long)(pbVar2 + 1);
  *(uint *)(param_1 + 1) = uVar1 - 2;
  return;
}

