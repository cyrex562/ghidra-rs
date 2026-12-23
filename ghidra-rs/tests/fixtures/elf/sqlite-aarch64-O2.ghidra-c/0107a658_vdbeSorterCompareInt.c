
ulong vdbeSorterCompareInt
                (long param_1,int *param_2,byte *param_3,undefined4 param_4,byte *param_5,
                undefined4 param_6)

{
  byte *pbVar1;
  byte *pbVar2;
  uint uVar3;
  byte bVar4;
  byte bVar5;
  long lVar6;
  uint uVar7;
  ulong uVar8;
  byte *pbVar9;
  byte *pbVar10;
  undefined8 uVar11;
  
  bVar4 = param_3[1];
  bVar5 = param_5[1];
  uVar7 = (uint)bVar4 - (uint)bVar5;
  pbVar1 = param_3 + *param_3;
  pbVar2 = param_5 + *param_5;
  if (uVar7 == 0) {
    if (0xfffffff9 < bVar4 - 7) {
      uVar7 = (uint)(byte)vdbeSorterCompareInt_aLen[bVar4];
      if ((byte)vdbeSorterCompareInt_aLen[bVar4] < 2) {
        uVar7 = 1;
      }
      uVar8 = (ulong)uVar7;
      pbVar9 = pbVar1;
      pbVar10 = pbVar2;
      do {
        if ((uint)*pbVar9 - (uint)*pbVar10 != 0) {
          uVar7 = (uint)*pbVar9 - (uint)*pbVar10;
          if ((((uint)*pbVar2 ^ (int)(char)*pbVar1) & 0x80) != 0) {
            uVar7 = (int)(char)*pbVar1 >> 7 | 1;
          }
          goto LAB_0107a7a4;
        }
        uVar8 = uVar8 - 1;
        pbVar9 = pbVar9 + 1;
        pbVar10 = pbVar10 + 1;
      } while (uVar8 != 0);
    }
    lVar6 = *(long *)(*(long *)(param_1 + 0x10) + 0x28);
    if (1 < *(ushort *)(lVar6 + 6)) {
      uVar11 = *(undefined8 *)(param_1 + 0x18);
      if (*param_2 == 0) {
        sqlite3VdbeRecordUnpack(lVar6,param_6,param_5,uVar11);
        *param_2 = 1;
      }
      uVar8 = sqlite3VdbeRecordCompareWithSkip(param_4,param_3,uVar11,1);
      return uVar8;
    }
    uVar8 = 0;
  }
  else {
    if ((bVar4 < 8) || (bVar5 < 8)) {
      if (7 < bVar4) {
        uVar7 = 0xffffffff;
      }
      uVar3 = uVar7;
      if (7 < bVar5) {
        uVar3 = 1;
      }
      if ((int)uVar3 < 1) {
        if (0x7fffffff < (uint)(int)(char)*pbVar2) {
          uVar7 = 1;
        }
      }
      else {
        if (0x7fffffff < (uint)(int)(char)*pbVar1) {
          uVar3 = 0xffffffff;
        }
        uVar7 = uVar3;
      }
    }
LAB_0107a7a4:
    uVar3 = -uVar7;
    if (**(char **)(*(long *)(*(long *)(param_1 + 0x10) + 0x28) + 0x18) == '\0') {
      uVar3 = uVar7;
    }
    uVar8 = (ulong)uVar3;
  }
  return uVar8;
}

