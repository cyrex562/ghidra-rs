
/* WARNING: Removing unreachable block (ram,0x0107d5c8) */

undefined8 sqlite3GetInt32(byte *param_1,uint *param_2)

{
  byte bVar1;
  byte bVar2;
  byte *pbVar3;
  bool bVar4;
  long lVar5;
  uint uVar6;
  ulong uVar7;
  byte *pbVar8;
  
  bVar1 = *param_1;
  if (bVar1 == 0x2d) {
    param_1 = param_1 + 1;
    lVar5 = -1;
LAB_0107d420:
    bVar2 = *param_1;
  }
  else {
    if (bVar1 == 0x30) {
      if (((param_1[1] | 0x20) == 0x78) && (((byte)sqlite3CtypeMap[param_1[2]] >> 3 & 1) != 0)) {
        pbVar3 = param_1 + 4;
        do {
          pbVar8 = pbVar3;
          bVar1 = pbVar8[-2];
          pbVar3 = pbVar8 + 1;
        } while ((ulong)bVar1 == 0x30);
        if (((byte)sqlite3CtypeMap[bVar1] >> 3 & 1) == 0) {
          uVar6 = 0;
          bVar4 = true;
        }
        else {
          bVar2 = pbVar8[-1];
          uVar6 = ((uint)(int)(char)(bVar1 << 1) >> 7 & 0xfffffff9) + (uint)bVar1 & 0xf;
          if (((byte)sqlite3CtypeMap[bVar2] >> 3 & 1) != 0) {
            bVar1 = *pbVar8;
            uVar6 = ((uint)(int)(char)(bVar2 << 1) >> 7 & 0xfffffff9) + (uint)bVar2 & 0xf |
                    uVar6 << 4;
            if (((byte)sqlite3CtypeMap[bVar1] >> 3 & 1) != 0) {
              bVar2 = pbVar8[1];
              uVar6 = ((uint)(int)(char)(bVar1 << 1) >> 7 & 0xfffffff9) + (uint)bVar1 & 0xf |
                      uVar6 << 4;
              if (((byte)sqlite3CtypeMap[bVar2] >> 3 & 1) != 0) {
                bVar1 = pbVar8[2];
                uVar6 = ((uint)(int)(char)(bVar2 << 1) >> 7 & 0xfffffff9) + (uint)bVar2 & 0xf |
                        uVar6 << 4;
                if (((byte)sqlite3CtypeMap[bVar1] >> 3 & 1) != 0) {
                  bVar2 = pbVar8[3];
                  uVar6 = ((uint)(int)(char)(bVar1 << 1) >> 7 & 0xfffffff9) + (uint)bVar1 & 0xf |
                          uVar6 << 4;
                  if (((byte)sqlite3CtypeMap[bVar2] >> 3 & 1) != 0) {
                    bVar1 = pbVar8[4];
                    uVar6 = ((uint)(int)(char)(bVar2 << 1) >> 7 & 0xfffffff9) + (uint)bVar2 & 0xf |
                            uVar6 << 4;
                    if (((byte)sqlite3CtypeMap[bVar1] >> 3 & 1) != 0) {
                      bVar2 = pbVar8[5];
                      uVar6 = ((uint)(int)(char)(bVar1 << 1) >> 7 & 0xfffffff9) + (uint)bVar1 & 0xf
                              | uVar6 << 4;
                      if (((byte)sqlite3CtypeMap[bVar2] >> 3 & 1) != 0) {
                        bVar4 = (sqlite3CtypeMap[pbVar8[6]] & 8) == 0;
                        uVar6 = ((uint)(int)(char)(bVar2 << 1) >> 7 & 0xfffffff9) + (uint)bVar2 &
                                0xf | uVar6 << 4;
                        if ((int)uVar6 < 0) {
                          return 0;
                        }
                        goto LAB_0107d6ec;
                      }
                    }
                  }
                }
              }
            }
          }
          bVar4 = true;
        }
LAB_0107d6ec:
        if (!bVar4) {
          return 0;
        }
        goto LAB_0107d584;
      }
      lVar5 = 0;
      goto LAB_0107d420;
    }
    if (bVar1 == 0x2b) {
      lVar5 = 0;
      param_1 = param_1 + 1;
      goto LAB_0107d420;
    }
    lVar5 = 0;
    bVar2 = bVar1;
  }
  uVar6 = (uint)bVar2;
  if (uVar6 - 0x3a < 0xfffffff6) {
    return 0;
  }
  while (uVar6 == 0x30) {
    param_1 = param_1 + 1;
    uVar6 = (uint)*param_1;
  }
  if (uVar6 - 0x30 < 10) {
    uVar7 = (ulong)(uVar6 & 0xf);
    if (param_1[1] - 0x30 < 10) {
      uVar7 = ((ulong)param_1[1] & 0xf) + uVar7 * 10;
      if (param_1[2] - 0x30 < 10) {
        uVar7 = ((ulong)param_1[2] & 0xf) + uVar7 * 10;
        if (param_1[3] - 0x30 < 10) {
          uVar7 = ((ulong)param_1[3] & 0xf) + uVar7 * 10;
          if (param_1[4] - 0x30 < 10) {
            uVar7 = ((ulong)param_1[4] & 0xf) + uVar7 * 10;
            if (param_1[5] - 0x30 < 10) {
              uVar7 = ((ulong)param_1[5] & 0xf) + uVar7 * 10;
              if (param_1[6] - 0x30 < 10) {
                uVar7 = ((ulong)param_1[6] & 0xf) + uVar7 * 10;
                if (param_1[7] - 0x30 < 10) {
                  uVar7 = ((ulong)param_1[7] & 0xf) + uVar7 * 10;
                  if (param_1[8] - 0x30 < 10) {
                    uVar7 = ((ulong)param_1[8] & 0xf) + uVar7 * 10;
                    if (param_1[9] - 0x30 < 10) {
                      if (param_1[10] - 0x30 < 10) {
                        return 0;
                      }
                      uVar7 = ((ulong)param_1[9] & 0xf) + uVar7 * 10;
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
    uVar7 = 0;
  }
  if (0x7fffffff < (long)(uVar7 + lVar5)) {
    return 0;
  }
  uVar6 = -(uint)uVar7;
  if (bVar1 != 0x2d) {
    uVar6 = (uint)uVar7;
  }
LAB_0107d584:
  *param_2 = uVar6;
  return 1;
}

