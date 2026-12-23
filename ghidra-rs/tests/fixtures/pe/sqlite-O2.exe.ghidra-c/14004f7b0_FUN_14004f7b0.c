
undefined8 FUN_14004f7b0(byte *param_1,uint *param_2)

{
  byte *pbVar1;
  byte bVar2;
  byte *pbVar3;
  longlong lVar4;
  ulonglong uVar5;
  byte bVar6;
  uint uVar7;
  bool bVar8;
  
  bVar2 = *param_1;
  if (bVar2 == 0x2d) {
    param_1 = param_1 + 1;
    lVar4 = -1;
LAB_14004f807:
    bVar6 = *param_1;
  }
  else {
    if (bVar2 == 0x30) {
      if (((param_1[1] | 0x20) == 0x78) && (((&DAT_1400fd560)[param_1[2]] & 8) != 0)) {
        pbVar1 = param_1 + 2;
        do {
          pbVar3 = pbVar1;
          bVar2 = *pbVar3;
          pbVar1 = pbVar3 + 1;
        } while ((ulonglong)bVar2 == 0x30);
        bVar8 = true;
        if (((&DAT_1400fd560)[bVar2] & 8) == 0) {
          uVar7 = 0;
        }
        else {
          bVar6 = ((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf;
          uVar7 = (uint)bVar6;
          bVar2 = pbVar3[1];
          if (((&DAT_1400fd560)[bVar2] & 8) != 0) {
            uVar7 = (uint)(((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf) | (uint)bVar6 << 4;
            bVar2 = pbVar3[2];
            if (((&DAT_1400fd560)[bVar2] & 8) != 0) {
              uVar7 = (uint)(((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf) | uVar7 << 4;
              bVar2 = pbVar3[3];
              if (((&DAT_1400fd560)[bVar2] & 8) != 0) {
                uVar7 = (uint)(((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf) | uVar7 << 4;
                bVar2 = pbVar3[4];
                if (((&DAT_1400fd560)[bVar2] & 8) != 0) {
                  uVar7 = (uint)(((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf) | uVar7 << 4;
                  bVar2 = pbVar3[5];
                  if (((&DAT_1400fd560)[bVar2] & 8) != 0) {
                    uVar7 = (uint)(((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf) | uVar7 << 4;
                    bVar2 = pbVar3[6];
                    if (((&DAT_1400fd560)[bVar2] & 8) != 0) {
                      uVar7 = (uint)(((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf) | uVar7 << 4;
                      bVar2 = pbVar3[7];
                      if (((&DAT_1400fd560)[bVar2] & 8) != 0) {
                        uVar7 = uVar7 << 4 |
                                (uint)(((char)(bVar2 * '\x02') >> 7 & 9U) + bVar2 & 0xf);
                        bVar8 = ((&DAT_1400fd560)[pbVar3[8]] & 8) == 0;
                      }
                    }
                  }
                }
              }
            }
          }
        }
        if ((int)uVar7 < 0) {
          return 0;
        }
        if (!bVar8) {
          return 0;
        }
        goto LAB_14004f979;
      }
LAB_14004f804:
      lVar4 = 0;
      goto LAB_14004f807;
    }
    if (bVar2 == 0x2b) {
      param_1 = param_1 + 1;
      goto LAB_14004f804;
    }
    lVar4 = 0;
    bVar6 = bVar2;
  }
  if ((byte)(bVar6 - 0x3a) < 0xf6) {
    return 0;
  }
  while (bVar6 == 0x30) {
    pbVar1 = param_1 + 1;
    param_1 = param_1 + 1;
    bVar6 = *pbVar1;
  }
  if ((byte)(bVar6 - 0x30) < 10) {
    uVar5 = (ulonglong)(bVar6 & 0xf);
    if ((byte)(param_1[1] - 0x30) < 10) {
      uVar5 = (ulonglong)(param_1[1] & 0xf) + uVar5 * 10;
      if ((byte)(param_1[2] - 0x30) < 10) {
        uVar5 = (ulonglong)(param_1[2] & 0xf) + uVar5 * 10;
        if ((byte)(param_1[3] - 0x30) < 10) {
          uVar5 = (ulonglong)(param_1[3] & 0xf) + uVar5 * 10;
          if ((byte)(param_1[4] - 0x30) < 10) {
            uVar5 = (ulonglong)(param_1[4] & 0xf) + uVar5 * 10;
            if ((byte)(param_1[5] - 0x30) < 10) {
              uVar5 = (ulonglong)(param_1[5] & 0xf) + uVar5 * 10;
              if ((byte)(param_1[6] - 0x30) < 10) {
                uVar5 = (ulonglong)(param_1[6] & 0xf) + uVar5 * 10;
                if ((byte)(param_1[7] - 0x30) < 10) {
                  uVar5 = (ulonglong)(param_1[7] & 0xf) + uVar5 * 10;
                  if ((byte)(param_1[8] - 0x30) < 10) {
                    uVar5 = (ulonglong)(param_1[8] & 0xf) + uVar5 * 10;
                    if ((byte)(param_1[9] - 0x30) < 10) {
                      if ((byte)(param_1[10] - 0x30) < 10) {
                        return 0;
                      }
                      uVar5 = (ulonglong)(param_1[9] & 0xf) + uVar5 * 10;
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  else {
    uVar5 = 0;
  }
  if (0x7fffffff < (longlong)(lVar4 + uVar5)) {
    return 0;
  }
  uVar7 = -(uint)uVar5;
  if (bVar2 != 0x2d) {
    uVar7 = (uint)uVar5;
  }
LAB_14004f979:
  *param_2 = uVar7;
  return 1;
}

