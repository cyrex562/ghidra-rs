
undefined8 sqlite3PragmaVtabRegister(undefined8 param_1,long param_2)

{
  int iVar1;
  byte bVar2;
  uint uVar3;
  undefined8 uVar4;
  int iVar5;
  int iVar6;
  byte *pbVar7;
  long lVar8;
  
  iVar5 = 0;
  iVar6 = 0x41;
LAB_01081a80:
  lVar8 = 7;
  uVar3 = (uint)(iVar5 + iVar6) >> 1;
  pbVar7 = (&aPragmaName)[(ulong)uVar3 * 3];
  do {
    bVar2 = *(byte *)(param_2 + lVar8);
    if (bVar2 == *pbVar7) {
      if (bVar2 == 0) {
        if (((&DAT_01106fc9)[(ulong)uVar3 * 0x18] & 0x30) == 0) {
          return 0;
        }
        uVar4 = sqlite3VtabCreateModule
                          (param_1,param_2,pragmaVtabModule,&aPragmaName + (ulong)uVar3 * 3,0);
        return uVar4;
      }
    }
    else if ((uint)(byte)sqlite3UpperToLower[bVar2] != (uint)(byte)sqlite3UpperToLower[*pbVar7])
    break;
    pbVar7 = pbVar7 + 1;
    lVar8 = lVar8 + 1;
  } while( true );
  iVar1 = uVar3 - 1;
  if (-1 < (int)((uint)(byte)sqlite3UpperToLower[bVar2] - (uint)(byte)sqlite3UpperToLower[*pbVar7]))
  {
    iVar5 = uVar3 + 1;
    iVar1 = iVar6;
  }
  iVar6 = iVar1;
  if (iVar1 < iVar5) {
    return 0;
  }
  goto LAB_01081a80;
}

