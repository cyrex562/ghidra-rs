
int __cdecl FUN_00401280(byte *param_1,byte *param_2)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  int iVar4;
  
  bVar1 = *param_1;
  while( true ) {
    if ((bVar1 == 0) || (bVar1 = *param_2, bVar1 == 0)) {
      return (uint)*param_1 - (uint)*param_2;
    }
    bVar2 = *param_1;
    iVar4 = (char)bVar2 + 0x20;
    if (0x19 < (byte)(bVar2 + 0xbf)) {
      iVar4 = (int)(char)bVar2;
    }
    if (((char)bVar1 < 'A') || ('Z' < (char)bVar1)) {
      iVar3 = (int)(char)bVar1;
    }
    else {
      iVar3 = (char)bVar1 + 0x20;
    }
    if (iVar4 != iVar3) break;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
    bVar1 = *param_1;
  }
  return iVar4 - iVar3;
}

