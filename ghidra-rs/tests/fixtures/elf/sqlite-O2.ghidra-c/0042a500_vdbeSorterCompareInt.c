
ulong vdbeSorterCompareInt
                (long param_1,int *param_2,byte *param_3,undefined4 param_4,byte *param_5,
                undefined4 param_6)

{
  byte bVar1;
  byte bVar2;
  undefined8 uVar3;
  long lVar4;
  byte *pbVar5;
  uint uVar6;
  ulong uVar7;
  byte *pbVar8;
  
  bVar1 = param_3[1];
  bVar2 = param_5[1];
  pbVar8 = param_3 + *param_3;
  pbVar5 = param_5 + *param_5;
  if (bVar1 == bVar2) {
    if (aLen_18[bVar1] != 0) {
      lVar4 = 0;
      do {
        uVar7 = (ulong)((uint)pbVar8[lVar4] - (uint)pbVar5[lVar4]);
        if ((uint)pbVar8[lVar4] - (uint)pbVar5[lVar4] != 0) {
          if ((char)(*pbVar8 ^ *pbVar5) < '\0') {
            uVar7 = (ulong)((int)(char)*pbVar8 >> 0x1f | 1);
          }
          goto LAB_0042a542;
        }
        lVar4 = lVar4 + 1;
      } while ((int)lVar4 < (int)(uint)(byte)aLen_18[bVar1]);
    }
    lVar4 = *(long *)(*(long *)(param_1 + 0x10) + 0x28);
    if (*(ushort *)(lVar4 + 6) < 2) {
      return 0;
    }
    uVar3 = *(undefined8 *)(param_1 + 0x18);
    if (*param_2 == 0) {
      sqlite3VdbeRecordUnpack(lVar4,param_6,param_5,uVar3);
      *param_2 = 1;
    }
    uVar7 = sqlite3VdbeRecordCompareWithSkip(param_4,param_3,uVar3,1);
    return uVar7;
  }
  uVar6 = (uint)bVar1;
  if (bVar1 < 8) {
    if (bVar2 < 8) goto LAB_0042a640;
    uVar7 = 1;
LAB_0042a62a:
    if ((char)*pbVar8 < '\0') {
      uVar7 = 0xffffffff;
    }
  }
  else {
    if (7 < bVar2) {
      uVar7 = (ulong)(uVar6 - bVar2);
      goto LAB_0042a542;
    }
LAB_0042a640:
    if (uVar6 == 7 || bVar1 < 7) {
      uVar6 = uVar6 - bVar2;
      uVar7 = (ulong)uVar6;
      if (0 < (int)uVar6) goto LAB_0042a62a;
    }
    else {
      uVar7 = 0xffffffff;
    }
    if ((char)*pbVar5 < '\0') {
      uVar7 = 1;
    }
  }
LAB_0042a542:
  if (**(char **)(*(long *)(*(long *)(param_1 + 0x10) + 0x28) + 0x18) != '\0') {
    uVar7 = (ulong)(uint)-(int)uVar7;
  }
  return uVar7;
}

