
ulong vdbeSorterCompareText
                (long param_1,int *param_2,byte *param_3,undefined4 param_4,byte *param_5,
                undefined4 param_6)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  uint uVar4;
  long lVar5;
  ulong uVar6;
  uint uVar7;
  uint uVar8;
  undefined8 uVar9;
  ulong local_68;
  
  bVar1 = *param_3;
  bVar3 = param_3[1];
  bVar2 = *param_5;
  uVar7 = (uint)bVar3;
  if ((char)bVar3 < '\0') {
    bVar3 = param_3[2];
    if ((char)bVar3 < '\0') {
      if ((char)param_3[3] < 0) {
        sqlite3GetVarint(param_3 + 1,&local_68);
        uVar7 = (uint)local_68;
        if (local_68 >> 0x20 != 0) {
          uVar7 = 0xffffffff;
        }
      }
      else {
        uVar7 = (uVar7 & 0x7f) << 0xe | (bVar3 & 0x7f) << 7 | (int)(char)param_3[3];
      }
    }
    else {
      uVar7 = (uVar7 & 0x7f) << 7 | (uint)bVar3;
    }
  }
  bVar3 = param_5[1];
  uVar8 = (uint)bVar3;
  if ((char)bVar3 < '\0') {
    bVar3 = param_5[2];
    if ((char)bVar3 < '\0') {
      if ((char)param_5[3] < 0) {
        sqlite3GetVarint(param_5 + 1,&local_68);
        uVar8 = (uint)local_68;
        if (local_68 >> 0x20 != 0) {
          uVar8 = 0xffffffff;
        }
      }
      else {
        uVar8 = (uVar8 & 0x7f) << 0xe | (bVar3 & 0x7f) << 7 | (int)(char)param_5[3];
      }
    }
    else {
      uVar8 = (uVar8 & 0x7f) << 7 | (uint)bVar3;
    }
  }
  uVar4 = uVar7;
  if ((int)uVar8 <= (int)uVar7) {
    uVar4 = uVar8;
  }
  uVar4 = memcmp(param_3 + bVar1,param_5 + bVar2,
                 (long)((ulong)((uVar4 - 0xd) - ((int)(uVar4 - 0xd) >> 0x1f)) << 0x20) >> 0x21);
  uVar7 = uVar7 - uVar8;
  if (uVar4 != 0) {
    uVar7 = uVar4;
  }
  lVar5 = *(long *)(*(long *)(param_1 + 0x10) + 0x28);
  if (uVar7 == 0) {
    if (1 < *(ushort *)(lVar5 + 6)) {
      uVar9 = *(undefined8 *)(param_1 + 0x18);
      if (*param_2 == 0) {
        sqlite3VdbeRecordUnpack(lVar5,param_6,param_5,uVar9);
        *param_2 = 1;
      }
      uVar6 = sqlite3VdbeRecordCompareWithSkip(param_4,param_3,uVar9,1);
      return uVar6;
    }
    uVar6 = 0;
  }
  else {
    uVar8 = -uVar7;
    if (**(char **)(lVar5 + 0x18) == '\0') {
      uVar8 = uVar7;
    }
    uVar6 = (ulong)uVar8;
  }
  return uVar6;
}

