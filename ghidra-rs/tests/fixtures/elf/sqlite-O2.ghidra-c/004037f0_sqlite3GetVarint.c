
undefined8 sqlite3GetVarint(byte *param_1,ulong *param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  ulong uVar4;
  uint uVar5;
  uint uVar6;
  undefined8 uVar7;
  
  bVar1 = *param_1;
  uVar4 = (ulong)(char)bVar1;
  uVar7 = 1;
  if ((char)bVar1 < '\0') {
    bVar2 = param_1[1];
    if (-1 < (char)bVar2) {
      *param_2 = (ulong)((bVar1 & 0x7f) << 7 | (int)(char)bVar2);
      return 2;
    }
    uVar3 = (uint)bVar1 << 0xe | (uint)param_1[2];
    if ((param_1[2] & 0x80) == 0) {
      uVar4 = (ulong)(((int)(char)bVar2 & 0x7fU) << 7 | uVar3 & 0x1fc07f);
      uVar7 = 3;
    }
    else {
      uVar5 = ((uint)bVar2 << 0xe | (uint)param_1[3]) & 0x1fc07f;
      if ((param_1[3] & 0x80) == 0) {
        uVar7 = 4;
        uVar4 = (ulong)((uVar3 & 0x1fc07f) << 7 | uVar5);
      }
      else {
        bVar2 = param_1[4];
        uVar6 = (uVar3 & 0x3c07f) << 0xe | (uint)bVar2;
        if ((bVar2 & 0x80) == 0) {
          uVar7 = 5;
          uVar4 = (ulong)CONCAT14(bVar1 >> 4,uVar5 << 7 | uVar6) & 0x7ffffffff;
        }
        else {
          uVar3 = (uVar3 & 0x1fc07f) << 7 | uVar5;
          uVar5 = uVar5 << 0xe | (uint)param_1[5];
          if ((param_1[5] & 0x80) == 0) {
            uVar4 = CONCAT44(uVar3 >> 0x12,(uVar6 & 0x1fc07f) << 7 | uVar5);
            uVar7 = 6;
          }
          else {
            uVar6 = uVar6 << 0xe | (uint)param_1[6];
            if ((param_1[6] & 0x80) == 0) {
              uVar7 = 7;
              uVar4 = CONCAT44(uVar3 >> 0xb,(uVar5 & 0x1fc07f) << 7 | uVar6 & 0xf01fc07f);
            }
            else {
              uVar6 = uVar6 & 0x1fc07f;
              uVar5 = uVar5 << 0xe | (uint)param_1[7];
              if ((param_1[7] & 0x80) == 0) {
                uVar7 = 8;
                uVar4 = CONCAT44(uVar3 >> 4,uVar5 & 0xf01fc07f | uVar6 << 7);
              }
              else {
                uVar7 = 9;
                uVar4 = CONCAT44((bVar2 & 0x7f) >> 3 | uVar3 << 4,
                                 (uint)param_1[8] | uVar6 << 0xf | (uVar5 & 0x1fc07f) << 8);
              }
            }
          }
        }
      }
    }
  }
  *param_2 = uVar4;
  return uVar7;
}

