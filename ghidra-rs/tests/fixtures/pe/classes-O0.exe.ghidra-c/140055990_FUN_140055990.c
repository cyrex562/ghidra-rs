
undefined8 FUN_140055990(undefined8 *param_1,byte *param_2)

{
  byte bVar1;
  byte bVar2;
  byte *pbVar3;
  byte bVar4;
  
  pbVar3 = (byte *)*param_1;
  do {
    pbVar3 = pbVar3 + 1;
    bVar1 = *param_2;
    if (bVar1 == 0) {
      *param_1 = pbVar3;
      return 1;
    }
    param_2 = param_2 + 1;
    bVar2 = *pbVar3;
    bVar4 = bVar2 | 0x20;
    if (0x19 < (byte)(bVar2 + 0xbf)) {
      bVar4 = bVar2;
    }
  } while (bVar4 == bVar1);
  return 0;
}

