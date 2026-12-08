
int FUN_140001290(byte *param_1,byte *param_2)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  
  bVar1 = *param_1;
  while (bVar1 != 0) {
    bVar1 = *param_2;
    if (bVar1 == 0) break;
    bVar2 = *param_1;
    iVar4 = (char)bVar2 + 0x20;
    if (0x19 < (byte)(bVar2 + 0xbf)) {
      iVar4 = (int)(char)bVar2;
    }
    iVar3 = (char)bVar1 + 0x20;
    if (0x19 < (byte)(bVar1 + 0xbf)) {
      iVar3 = (int)(char)bVar1;
    }
    if (iVar4 != iVar3) {
      return iVar4 - iVar3;
    }
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
    bVar1 = *param_1;
  }
  return (uint)*param_1 - (uint)*param_2;
}

