
uint FUN_10018a38(uint param_1)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  float fVar10;
  ulonglong in_d0;
  undefined8 uVar11;
  undefined4 in_s3;
  
  fVar10 = (float)in_d0;
  if ((NAN(fVar10)) || (0x7f7fffff < (uint)ABS(fVar10))) {
LAB_10018a9c:
    return (uint)in_d0;
  }
  uVar7 = (uint)ABS(fVar10) >> 0x17;
  uVar9 = (uint)fVar10 & 0x80000000;
  if (uVar7 == 0) {
    uVar7 = 8 - LZCOUNT((int)fVar10 << 1);
  }
  if ((int)param_1 < 0) {
    if ((int)param_1 <= (int)-uVar7) {
      if ((int)(-0x17 - uVar7) <= (int)param_1) {
        bVar2 = (byte)in_d0;
        bVar3 = (byte)(in_d0 >> 8);
        bVar4 = (byte)(in_d0 >> 0x10);
        bVar1 = (byte)(in_d0 >> 0x18);
        uVar6 = (uint)fVar10 & 0x7fffff;
        iVar5 = 1 - (param_1 + uVar7);
        if (0 < (int)uVar7) {
          uVar6 = uVar6 + 0x800000;
        }
        if ((int)-param_1 < iVar5) {
          iVar5 = -param_1;
        }
        uVar8 = 0xffffffff;
        uVar7 = iVar5 - 1U & 0x1f;
        if (LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) <<
                                     1 | bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 |
                                  bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18
                    | (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1)
                                       << 1 | bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 |
                                    bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 | bVar3 >> 7) <<
                      0x10 | (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 |
                                              bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1) << 1 |
                                            bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                                          bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                    (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) <<
                                     1 | bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 |
                                  bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) ==
            uVar7) {
          uVar8 = 0xfffffffe;
        }
        return (uVar8 & (uVar6 >> uVar7) + 1 >> 1) + uVar9;
      }
      in_d0 = (ulonglong)uVar9;
      goto LAB_10018a9c;
    }
LAB_10018aaa:
    uVar7 = (int)fVar10 + param_1 * 0x800000;
  }
  else {
    if ((int)(0xfe - uVar7) < (int)param_1) {
      uVar11 = VectorBitwiseInsertIfFalse(in_d0,CONCAT44(in_s3,0x7f800000),0x8000000080000000);
      return (uint)uVar11;
    }
    if ((int)(uVar7 + param_1) < 1) {
      uVar7 = (int)fVar10 << (param_1 & 0xff);
    }
    else {
      if (0 < (int)uVar7) goto LAB_10018aaa;
      uVar7 = (int)fVar10 << (1 - uVar7 & 0xff) & 0x7fffffU | (uVar7 + param_1) * 0x800000;
    }
    uVar7 = uVar7 | uVar9;
  }
  return uVar7;
}

