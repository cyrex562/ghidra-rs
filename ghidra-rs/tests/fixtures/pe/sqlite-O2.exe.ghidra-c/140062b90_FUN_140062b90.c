
byte * FUN_140062b90(longlong param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  byte *pbVar2;
  byte bVar3;
  ulonglong uVar4;
  int iVar5;
  byte bVar6;
  
  if ((param_2 != (undefined8 *)0x0) &&
     (puVar1 = (undefined8 *)*param_2, puVar1 != (undefined8 *)0x0)) {
    uVar4 = (ulonglong)*(uint *)(param_2 + 1);
    pbVar2 = (byte *)FUN_14001cfd0(param_1,uVar4 + 1);
    if (pbVar2 != (byte *)0x0) {
      FUN_1400d2d90((undefined8 *)pbVar2,puVar1,uVar4);
      pbVar2[uVar4] = 0;
      bVar6 = *pbVar2;
      if (-1 < (char)(&DAT_1400fd560)[bVar6]) {
        return pbVar2;
      }
      bVar3 = 0x5d;
      if (bVar6 != 0x5b) {
        bVar3 = bVar6;
      }
      iVar5 = 1;
      uVar4 = 0;
      do {
        bVar6 = pbVar2[iVar5];
        if (pbVar2[iVar5] == bVar3) {
          if (pbVar2[(longlong)iVar5 + 1] != bVar3) {
            pbVar2[uVar4 & 0xffffffff] = 0;
            return pbVar2;
          }
          iVar5 = iVar5 + 1;
          bVar6 = bVar3;
        }
        pbVar2[uVar4] = bVar6;
        uVar4 = uVar4 + 1;
        iVar5 = iVar5 + 1;
      } while( true );
    }
  }
  return (byte *)0x0;
}

