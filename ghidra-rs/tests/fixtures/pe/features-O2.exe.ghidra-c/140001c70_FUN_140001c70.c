
int FUN_140001c70(longlong param_1,longlong param_2)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  longlong lVar4;
  int iVar5;
  
  lVar4 = 0;
  do {
    bVar1 = *(byte *)(param_1 + lVar4);
    iVar5 = (int)(char)bVar1;
    bVar2 = *(byte *)(param_2 + lVar4);
    if ((iVar5 == 0) || (bVar2 == 0)) {
      return (uint)bVar1 - (uint)bVar2;
    }
    iVar3 = iVar5 + 0x20;
    if (0x19 < (byte)(bVar1 + 0xbf)) {
      iVar3 = iVar5;
    }
    iVar5 = (char)bVar2 + 0x20;
    if (0x19 < (byte)(bVar2 + 0xbf)) {
      iVar5 = (int)(char)bVar2;
    }
    lVar4 = lVar4 + 1;
  } while (iVar3 - iVar5 == 0);
  return iVar3 - iVar5;
}

