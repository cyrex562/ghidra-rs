
undefined8 sqlite3HasExplicitNulls(undefined8 param_1,uint *param_2)

{
  char *pcVar1;
  ulong uVar2;
  byte *pbVar3;
  
  if ((param_2 == (uint *)0x0) || (uVar2 = (ulong)*param_2, (int)*param_2 < 1)) {
    return 0;
  }
  pbVar3 = (byte *)((long)param_2 + 0x19);
  do {
    if ((*pbVar3 >> 5 & 1) != 0) {
      pcVar1 = "FIRST";
      if (pbVar3[-1] != 3 && pbVar3[-1] != 0) {
        pcVar1 = "LAST";
      }
      sqlite3ErrorMsg(param_1,"unsupported use of NULLS %s",pcVar1);
      return 1;
    }
    uVar2 = uVar2 - 1;
    pbVar3 = pbVar3 + 0x18;
  } while (uVar2 != 0);
  return 0;
}

