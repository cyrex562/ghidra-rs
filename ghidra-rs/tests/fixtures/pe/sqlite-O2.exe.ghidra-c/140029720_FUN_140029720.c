
undefined8 FUN_140029720(byte *param_1,ulonglong *param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  undefined8 in_RAX;
  undefined8 uVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  uint uVar8;
  
  bVar1 = *param_1;
  uVar7 = (ulonglong)(char)bVar1;
  if ((longlong)uVar7 < 0) {
    bVar2 = param_1[1];
    uVar5 = (ulonglong)(char)bVar2;
    if ((longlong)uVar5 < 0) {
      uVar6 = ((uint)bVar1 << 0xe | (uint)param_1[2]) & 0x1fc07f;
      if ((char)param_1[2] < '\0') {
        uVar8 = ((uint)bVar2 << 0xe | (uint)param_1[3]) & 0x1fc07f;
        if ((char)param_1[3] < '\0') {
          bVar1 = param_1[4];
          uVar3 = uVar6 << 0xe | (uint)bVar1;
          if ((char)bVar1 < '\0') {
            uVar6 = uVar6 << 7 | uVar8;
            uVar8 = uVar8 << 0xe | (uint)param_1[5];
            if ((char)param_1[5] < '\0') {
              uVar3 = uVar3 << 0xe | (uint)param_1[6];
              if ((char)param_1[6] < '\0') {
                uVar3 = uVar3 & 0x1fc07f;
                uVar8 = uVar8 << 0xe | (uint)param_1[7];
                if ((char)param_1[7] < '\0') {
                  uVar3 = uVar3 << 0xf;
                  uVar7 = CONCAT44(bVar1 >> 3 & 0xf | uVar6 << 4,
                                   (uVar8 & 0x1fc07f) << 8 | param_1[8] | uVar3);
                  uVar4 = CONCAT71((uint7)(uint3)(uVar3 >> 8),9);
                }
                else {
                  uVar8 = uVar3 << 7 | uVar8 & 0xf01fc07f;
                  uVar7 = CONCAT44(uVar6 >> 4,uVar8);
                  uVar4 = CONCAT71((uint7)(uint3)(uVar8 >> 8),8);
                }
              }
              else {
                uVar3 = uVar3 & 0xf01fc07f;
                uVar7 = CONCAT44(uVar6 >> 0xb,(uVar8 & 0x1fc07f) << 7 | uVar3);
                uVar4 = CONCAT71((uint7)(uint3)(uVar3 >> 8),7);
              }
            }
            else {
              uVar3 = (uVar3 & 0x1fc07f) << 7;
              uVar7 = CONCAT44(uVar6 >> 0x12,uVar8 | uVar3);
              uVar4 = CONCAT71((uint7)(uint3)(uVar3 >> 8),6);
            }
          }
          else {
            uVar3 = uVar3 | uVar8 << 7;
            uVar7 = CONCAT44(uVar6 >> 0x12,uVar3);
            uVar4 = CONCAT71((uint7)(uint3)(uVar3 >> 8),5);
          }
        }
        else {
          uVar7 = (ulonglong)(uVar8 | uVar6 << 7);
          uVar4 = 4;
        }
      }
      else {
        uVar7 = (ulonglong)(uVar6 | (bVar2 & 0x7f) << 7);
        uVar4 = 3;
      }
    }
    else {
      uVar7 = ((int)(char)bVar1 & 0x7fU) << 7 | uVar5;
      uVar4 = CONCAT71((int7)(uVar5 >> 8),2);
    }
  }
  else {
    uVar4 = CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
  }
  *param_2 = uVar7;
  return uVar4;
}

