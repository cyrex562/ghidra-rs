
float __cdecl __trunctfsf2(float16 param_1)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  bool bVar5;
  int iVar6;
  uint uVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint local_60 [20];
  
  uVar9 = param_1._12_4_ & 0x7fffffff;
  if (uVar9 + 0xc07f0000 < uVar9 + 0xbf810000) {
    uVar9 = param_1._12_4_ << 7 | param_1._8_4_ >> 0x19;
    uVar11 = param_1._8_4_ & 0x1ffffff;
    if (0x1000000 < uVar11 ||
        0x1000000 - uVar11 <
        (uint)(param_1._4_4_ != 0 || (uint)-param_1._4_4_ < (uint)(param_1._0_4_ != 0))) {
      uVar10 = uVar9 + 0x40000001;
      goto LAB_0043269d;
    }
    uVar10 = uVar9 + 0x40000000;
    if ((param_1._0_4_ != 0 || uVar11 != 0x1000000) || param_1._4_4_ != 0) goto LAB_0043269d;
  }
  else {
    if (0x7fff0000 < uVar9 ||
        0x7fff0000 - uVar9 <
        (uint)(param_1._8_4_ != 0 ||
              -param_1._8_4_ <
              (uint)(param_1._4_4_ != 0 || (uint)-param_1._4_4_ < (uint)(param_1._0_4_ != 0)))) {
      uVar10 = (param_1._12_4_ & 0x7fff) << 7 | param_1._8_4_ >> 0x19 | 0x7fc00000;
      goto LAB_0043269d;
    }
    uVar10 = 0x7f800000;
    if (0x407effff < uVar9) goto LAB_0043269d;
    uVar10 = 0;
    uVar11 = 0x3f81 - (uVar9 >> 0x10);
    if (0x70 < uVar11) goto LAB_0043269d;
    bVar8 = (char)(uVar9 >> 0x10) - 1;
    local_60[0xf] = param_1._12_4_ & 0xffff | 0x10000;
    local_60[0xc] = param_1._0_4_;
    local_60[8] = 0;
    local_60[9] = 0;
    local_60[10] = 0;
    local_60[0xb] = 0;
    local_60[0xe] = param_1._8_4_;
    local_60[0xd] = param_1._4_4_;
    iVar6 = (int)(char)-(bVar8 >> 3 & 0xc);
    uVar9 = *(uint *)((int)local_60 + iVar6 + 0x30);
    uVar10 = *(uint *)((int)local_60 + iVar6 + 0x38);
    uVar7 = *(uint *)((int)local_60 + iVar6 + 0x34);
    bVar2 = (uVar7 | *(uint *)((int)local_60 + iVar6 + 0x3c)) << (bVar8 & 0x1f) != 0;
    bVar3 = (uVar9 | uVar10) >> 0x20 - (bVar8 & 0x1f) != 0;
    bVar1 = uVar9 << (bVar8 & 0x1f) != 0;
    bVar4 = uVar10 << (bVar8 & 0x1f) != 0;
    bVar5 = uVar7 >> 0x20 - (bVar8 & 0x1f) != 0;
    local_60[0] = param_1._0_4_;
    local_60[4] = 0;
    local_60[5] = 0;
    local_60[6] = 0;
    local_60[7] = 0;
    local_60[2] = param_1._8_4_;
    local_60[1] = param_1._4_4_;
    local_60[3] = local_60[0xf];
    uVar7 = (uint)((byte)(uVar11 >> 3) & 0xc);
    uVar9 = *(uint *)((int)local_60 + uVar7 + 8);
    uVar10 = *(uint *)((int)local_60 + uVar7 + 4);
    bVar8 = (byte)uVar11;
    uVar12 = uVar10 >> (bVar8 & 0x1f) | uVar9 << 0x20 - (bVar8 & 0x1f);
    uVar11 = *(uint *)((int)local_60 + uVar7 + 0xc);
    uVar7 = *(uint *)((int)local_60 + uVar7) >> (bVar8 & 0x1f);
    iVar6 = uVar10 << 0x20 - (bVar8 & 0x1f);
    uVar9 = uVar9 >> (bVar8 & 0x1f) | uVar11 << 0x20 - (bVar8 & 0x1f);
    uVar10 = (uVar11 >> (bVar8 & 0x1f)) << 7 | uVar9 >> 0x19;
    uVar9 = uVar9 & 0x1ffffff;
    if (0xffffff < uVar9 &&
        (uint)(uVar12 < ((uVar7 == 0 && iVar6 == 0) &&
                        ((!bVar2 && !bVar3) && (!bVar1 && (!bVar4 && !bVar5))))) <=
        uVar9 - 0x1000000) {
      uVar10 = uVar10 + 1;
      goto LAB_0043269d;
    }
    if ((((uVar7 != 0 || iVar6 != 0) || ((bVar2 || bVar3) || (bVar1 || (bVar4 || bVar5)))) ||
        uVar9 != 0x1000000) || uVar12 != 0) goto LAB_0043269d;
    uVar9 = uVar10;
  }
  uVar10 = uVar10 + (uVar9 & 1);
LAB_0043269d:
  return (float)(param_1._12_4_ & 0x80000000 | uVar10);
}

