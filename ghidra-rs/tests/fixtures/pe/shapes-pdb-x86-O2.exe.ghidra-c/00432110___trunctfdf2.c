
double __cdecl __trunctfdf2(float16 param_1)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  byte bVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  bool bVar13;
  uint local_60 [20];
  
  uVar6 = param_1._12_4_ & 0x7fffffff;
  if (uVar6 + 0xc3ff0000 < uVar6 + 0xbc010000) {
    uVar7 = param_1._12_4_ << 4 | param_1._8_4_ >> 0x1c;
    uVar11 = param_1._8_4_ << 4 | param_1._4_4_ >> 0x1c;
    uVar6 = param_1._4_4_ & 0xfffffff;
    if (uVar6 < 0x8000001 && (uint)(param_1._0_4_ != 0) <= 0x8000000 - uVar6) {
      uVar7 = uVar7 + 0x40000000;
      if (param_1._0_4_ == 0 && uVar6 == 0x8000000) {
        uVar6 = param_1._4_4_ >> 0x1c & 1;
        bVar13 = CARRY4(uVar6,uVar11);
        uVar11 = uVar6 + uVar11;
        uVar7 = uVar7 + bVar13;
      }
    }
    else {
      bVar13 = 0xfffffffe < uVar11;
      uVar11 = uVar11 + 1;
      uVar7 = uVar7 + 0x40000000 + (uint)bVar13;
    }
  }
  else {
    uVar11 = 0;
    if (uVar6 < 0x7fff0001 &&
        (uint)(param_1._8_4_ != 0 ||
              -param_1._8_4_ <
              (uint)(param_1._4_4_ != 0 || -param_1._4_4_ < (uint)(param_1._0_4_ != 0))) <=
        0x7fff0000 - uVar6) {
      uVar7 = 0x7ff00000;
      if (uVar6 < 0x43ff0000) {
        uVar11 = 0;
        uVar8 = 0x3c01 - (uVar6 >> 0x10);
        uVar7 = 0;
        if (uVar8 < 0x71) {
          bVar5 = (char)(uVar6 >> 0x10) - 1;
          local_60[0xf] = param_1._12_4_ & 0xffff | 0x10000;
          local_60[8] = 0;
          local_60[9] = 0;
          local_60[10] = 0;
          local_60[0xb] = 0;
          local_60[0xd] = param_1._4_4_;
          local_60[0xe] = param_1._8_4_;
          local_60[0xc] = param_1._0_4_;
          iVar9 = (int)(char)-(bVar5 >> 3 & 0xc);
          uVar6 = *(uint *)((int)local_60 + iVar9 + 0x30);
          uVar11 = *(uint *)((int)local_60 + iVar9 + 0x38);
          uVar7 = *(uint *)((int)local_60 + iVar9 + 0x34);
          bVar13 = (uVar7 | *(uint *)((int)local_60 + iVar9 + 0x3c)) << (bVar5 & 0x1f) != 0;
          bVar1 = (uVar6 | uVar11) >> 0x20 - (bVar5 & 0x1f) != 0;
          bVar2 = uVar6 << (bVar5 & 0x1f) != 0;
          bVar3 = uVar11 << (bVar5 & 0x1f) != 0;
          bVar4 = uVar7 >> 0x20 - (bVar5 & 0x1f) != 0;
          local_60[0] = param_1._0_4_;
          local_60[4] = 0;
          local_60[5] = 0;
          local_60[6] = 0;
          local_60[7] = 0;
          local_60[1] = param_1._4_4_;
          local_60[2] = param_1._8_4_;
          local_60[3] = local_60[0xf];
          uVar10 = (uint)((byte)(uVar8 >> 3) & 0xc);
          uVar6 = *(uint *)((int)local_60 + uVar10 + 4);
          uVar11 = *(uint *)((int)local_60 + uVar10 + 8);
          bVar5 = (byte)uVar8;
          uVar12 = uVar6 >> (bVar5 & 0x1f) | uVar11 << 0x20 - (bVar5 & 0x1f);
          uVar7 = *(uint *)((int)local_60 + uVar10 + 0xc);
          uVar8 = *(uint *)((int)local_60 + uVar10) >> (bVar5 & 0x1f);
          iVar9 = uVar6 << 0x20 - (bVar5 & 0x1f);
          uVar11 = uVar11 >> (bVar5 & 0x1f) | uVar7 << 0x20 - (bVar5 & 0x1f);
          uVar7 = (uVar7 >> (bVar5 & 0x1f)) << 4 | uVar11 >> 0x1c;
          uVar6 = uVar12 >> 0x1c;
          uVar11 = uVar11 << 4 | uVar6;
          uVar12 = uVar12 & 0xfffffff;
          if (uVar12 < 0x8000000 ||
              uVar12 + 0xf8000000 <
              (uint)((uVar8 == 0 && iVar9 == 0) &&
                    ((!bVar13 && !bVar1) && (!bVar2 && (!bVar3 && !bVar4))))) {
            if (((uVar8 != 0 || iVar9 != 0) || ((bVar13 || bVar1) || (bVar2 || (bVar3 || bVar4))))
                || uVar12 != 0x8000000) goto LAB_00432309;
            uVar6 = uVar6 & 1;
            bVar13 = CARRY4(uVar11,uVar6);
            uVar11 = uVar11 + uVar6;
          }
          else {
            bVar13 = 0xfffffffe < uVar11;
            uVar11 = uVar11 + 1;
          }
          uVar7 = uVar7 + bVar13;
        }
      }
    }
    else {
      uVar11 = param_1._4_4_ >> 0x1c | param_1._8_4_ << 4;
      uVar7 = (param_1._12_4_ & 0x7fff) << 4 | param_1._8_4_ >> 0x1c | 0x7ff80000;
    }
  }
LAB_00432309:
  return (double)CONCAT44(param_1._12_4_ & 0x80000000 | uVar7,uVar11);
}

