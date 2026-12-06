
int compare_ci(byte *param_1,byte *param_2)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  
  bVar1 = *param_1;
  if (bVar1 == 0) {
    bVar1 = *param_2;
    uVar4 = 0;
  }
  else {
    while( true ) {
      uVar4 = (uint)bVar1;
      bVar2 = *param_2;
      if (bVar2 == 0) break;
      iVar3 = (int)(char)bVar1;
      if ((byte)(bVar1 + 0xbf) < 0x1a) {
        iVar3 = (char)bVar1 + 0x20;
      }
      iVar5 = (int)(char)bVar2;
      if ((byte)(bVar2 + 0xbf) < 0x1a) {
        iVar5 = (char)bVar2 + 0x20;
      }
      if (iVar3 != iVar5) {
        return iVar3 - iVar5;
      }
      bVar1 = param_1[1];
      param_1 = param_1 + 1;
      if (bVar1 == 0) {
        return -(uint)param_2[1];
      }
      param_2 = param_2 + 1;
    }
    bVar1 = 0;
  }
  return uVar4 - bVar1;
}

