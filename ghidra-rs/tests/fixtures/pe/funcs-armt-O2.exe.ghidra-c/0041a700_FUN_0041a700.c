
uint FUN_0041a700(uint param_1,uint param_2)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  float extraout_r0;
  uint uVar5;
  int iVar6;
  uint uVar7;
  
  FUN_00429410(param_1);
  if (NAN(extraout_r0)) {
    return param_1;
  }
  if (0x7bff < (param_1 & 0x7fff)) {
    return param_1;
  }
  uVar5 = (param_1 & 0x7fff) >> 10;
  if (uVar5 == 0) {
    uVar5 = 5 - (LZCOUNT((param_1 & 0x7fff) << 1) - 0x10U & 0xffff);
  }
  if ((int)param_2 < 0) {
    if ((int)param_2 <= (int)-uVar5) {
      if ((int)param_2 < (int)(-10 - uVar5)) {
        return param_1 & 0x8000;
      }
      uVar7 = param_1 & 0x3ff;
      iVar6 = 1 - (uVar5 + param_2);
      if (0 < (int)uVar5) {
        uVar7 = uVar7 + 0x400;
      }
      if ((int)-param_2 < iVar6) {
        iVar6 = -param_2;
      }
      uVar5 = iVar6 - 1U & 0xf;
      bVar2 = (byte)param_1;
      bVar4 = (byte)(param_1 >> 8);
      bVar3 = (byte)(param_1 >> 0x10);
      bVar1 = (byte)(param_1 >> 0x18);
      return ~(uint)(LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 |
                                              bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1) << 1 |
                                            bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                                          bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                             (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                              bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                            bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 0x10 |
                             (uint)(byte)(((((((bVar3 >> 1 & 1 | 2) << 1 | bVar3 >> 2 & 1) << 1 |
                                             bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                           bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7)
                             << 8 | (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 |
                                                     bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1) << 1 |
                                                   bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                                                 bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) == uVar5) &
             (uVar7 >> uVar5) + 1 >> 1 | param_1 & 0xffff8000;
    }
LAB_0041a7e2:
    uVar5 = param_1 + param_2 * 0x400;
  }
  else {
    if ((int)(0x1e - uVar5) < (int)param_2) {
      return param_1 & 0xffff8000 | 0x7c00;
    }
    if ((int)(uVar5 + param_2) < 1) {
      uVar5 = param_1 << (param_2 & 0xff);
    }
    else {
      if (0 < (int)uVar5) goto LAB_0041a7e2;
      uVar5 = param_1 << (1 - uVar5 & 0xff) & 0x3ff | (uVar5 + param_2) * 0x400;
    }
    uVar5 = param_1 & 0x8000 | uVar5;
  }
  return uVar5;
}

