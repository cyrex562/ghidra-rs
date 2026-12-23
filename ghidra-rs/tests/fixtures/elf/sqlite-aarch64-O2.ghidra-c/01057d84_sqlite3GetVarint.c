
undefined8 sqlite3GetVarint(byte *param_1,ulong *param_2)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  undefined8 uVar6;
  ulong uVar7;
  ulong uVar8;
  
  bVar3 = *param_1;
  uVar7 = (ulong)(char)bVar3;
  if (-1 < (long)uVar7) {
    *param_2 = uVar7;
    return 1;
  }
  bVar4 = param_1[1];
  if (-1 < (long)(char)bVar4) {
    *param_2 = (uVar7 & 0x7f) << 7 | (long)(char)bVar4;
    return 2;
  }
  uVar1 = (int)(char)param_1[2] & 0x7fU | (bVar3 & 0x7f) << 0xe;
  if (-1 < (char)param_1[2]) {
    *param_2 = (ulong)(uVar1 | (bVar4 & 0x7f) << 7);
    return 3;
  }
  uVar2 = ((uint)param_1[3] | (uint)bVar4 << 0xe) & 0x1fc07f;
  if (-1 < (char)param_1[3]) {
    *param_2 = (ulong)(uVar2 | uVar1 << 7);
    return 4;
  }
  bVar4 = param_1[4];
  uVar5 = (uint)bVar4 | uVar1 << 0xe;
  if ((char)bVar4 < '\0') {
    uVar1 = uVar2 | uVar1 << 7;
    uVar2 = (uint)param_1[5] | uVar2 << 0xe;
    if ((char)param_1[5] < '\0') {
      uVar5 = (uint)param_1[6] | uVar5 << 0xe;
      if ((char)param_1[6] < '\0') {
        uVar5 = uVar5 & 0x1fc07f;
        uVar2 = (uint)param_1[7] | uVar2 << 0xe;
        if ((char)param_1[7] < '\0') {
          *param_2 = CONCAT44(bVar4 >> 3 & 0xf | uVar1 << 4,
                              (uint)param_1[8] | uVar5 << 0xf | (uVar2 & 0x1fc07f) << 8);
          return 9;
        }
        uVar7 = (ulong)(uVar1 >> 4);
        uVar6 = 8;
        uVar8 = (ulong)(uVar2 & 0xf01fc07f | uVar5 << 7);
      }
      else {
        uVar7 = (ulong)(uVar1 >> 0xb);
        uVar6 = 7;
        uVar8 = (ulong)(uVar5 & 0xf01fc07f | (uVar2 & 0x1fc07f) << 7);
      }
    }
    else {
      uVar7 = (ulong)(uVar1 >> 0x12);
      uVar6 = 6;
      uVar8 = (ulong)(uVar2 | (uVar5 & 0x1fc07f) << 7);
    }
  }
  else {
    uVar8 = (ulong)(uVar5 | uVar2 << 7);
    uVar7 = (ulong)((bVar3 & 0x7f) >> 4);
    uVar6 = 5;
  }
  *param_2 = uVar8 | uVar7 << 0x20;
  return uVar6;
}

