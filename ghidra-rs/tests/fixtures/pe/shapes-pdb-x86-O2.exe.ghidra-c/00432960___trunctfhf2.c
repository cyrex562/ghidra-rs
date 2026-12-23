
float2 __cdecl __trunctfhf2(float16 param_1)

{
  ushort uVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  bool bVar5;
  bool bVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  byte bVar10;
  uint uVar11;
  uint uVar12;
  ushort uVar13;
  uint uVar14;
  uint uVar15;
  uint local_60 [4];
  undefined1 local_50 [16];
  undefined1 local_40 [16];
  uint local_30 [8];
  
  uVar11 = param_1._12_4_ & 0x7fffffff;
  if (uVar11 + 0xc00f0000 < uVar11 + 0xbff10000) {
    uVar12 = param_1._12_4_ & 0x3f;
    uVar1 = (ushort)(uVar11 >> 6);
    if (uVar12 < 0x21 &&
        (uint)(param_1._8_4_ != 0 ||
              (uint)-param_1._8_4_ <
              (uint)(param_1._4_4_ != 0 || (uint)-param_1._4_4_ < (uint)(param_1._0_4_ != 0))) <=
        0x20 - uVar12) {
      uVar13 = uVar1 + 0x4000;
      if ((param_1._4_4_ == 0 && uVar12 == 0x20) && (param_1._0_4_ == 0 && param_1._8_4_ == 0)) {
        uVar13 = uVar13 + (uVar1 & 1);
      }
    }
    else {
      uVar13 = uVar1 + 0x4001;
    }
  }
  else if (uVar11 < 0x7fff0001 &&
           (uint)(param_1._8_4_ != 0 ||
                 (uint)-param_1._8_4_ <
                 (uint)(param_1._4_4_ != 0 || (uint)-param_1._4_4_ < (uint)(param_1._0_4_ != 0))) <=
           0x7fff0000 - uVar11) {
    uVar13 = 0x7c00;
    if (uVar11 < 0x400f0000) {
      uVar12 = 0x3ff1 - (uVar11 >> 0x10);
      if (uVar12 < 0x71) {
        bVar10 = (char)(uVar11 >> 0x10) + 0xf;
        local_30[3] = param_1._12_4_ & 0xffff | 0x10000;
        local_30[0] = param_1._0_4_;
        local_40 = (undefined1  [16])0x0;
        local_30[2] = param_1._8_4_;
        local_30[1] = param_1._4_4_;
        iVar7 = (int)(char)-(bVar10 >> 3 & 0xc);
        uVar11 = *(uint *)((int)local_30 + iVar7 + 8);
        uVar14 = *(uint *)((int)local_30 + iVar7 + 4);
        bVar3 = (uVar14 | *(uint *)((int)local_30 + iVar7 + 0xc)) << (bVar10 & 0x1f) != 0;
        bVar4 = (*(uint *)((int)local_30 + iVar7) | uVar11) >> 0x20 - (bVar10 & 0x1f) != 0;
        bVar2 = *(uint *)((int)local_30 + iVar7) << (bVar10 & 0x1f) != 0;
        bVar5 = uVar11 << (bVar10 & 0x1f) != 0;
        bVar6 = uVar14 >> 0x20 - (bVar10 & 0x1f) != 0;
        local_60[0] = param_1._0_4_;
        local_50 = (undefined1  [16])0x0;
        local_60[1] = param_1._4_4_;
        local_60[2] = param_1._8_4_;
        local_60[3] = local_30[3];
        bVar10 = (byte)uVar12;
        uVar8 = (uint)(bVar10 >> 3 & 0xc);
        uVar11 = *(uint *)((int)local_60 + uVar8 + 0xc);
        uVar12 = *(uint *)((int)local_60 + uVar8 + 8);
        uVar15 = uVar12 >> (bVar10 & 0x1f) | uVar11 << 0x20 - (bVar10 & 0x1f);
        uVar14 = *(uint *)((int)local_60 + uVar8 + 4);
        uVar9 = uVar14 >> (bVar10 & 0x1f) | uVar12 << 0x20 - (bVar10 & 0x1f);
        uVar12 = *(uint *)((int)local_60 + uVar8) >> (bVar10 & 0x1f);
        iVar7 = uVar14 << 0x20 - (bVar10 & 0x1f);
        uVar11 = uVar11 >> (bVar10 & 0x1f);
        uVar14 = uVar11 & 0x3f;
        uVar13 = (ushort)(uVar11 >> 6);
        if (uVar14 < 0x20 ||
            uVar14 - 0x20 <
            (uint)(uVar15 < (uVar9 < ((uVar12 == 0 && iVar7 == 0) &&
                                     ((!bVar3 && !bVar4) && (!bVar2 && (!bVar5 && !bVar6))))))) {
          if (!((uVar9 != 0 || uVar14 != 0x20) ||
               (((uVar12 != 0 || iVar7 != 0) || ((bVar3 || bVar4) || (bVar2 || (bVar5 || bVar6))))
               || uVar15 != 0))) {
            uVar13 = (uVar13 & 1) + uVar13;
          }
        }
        else {
          uVar13 = uVar13 + 1;
        }
      }
      else {
        uVar13 = 0;
      }
    }
  }
  else {
    uVar13 = (ushort)(uVar11 >> 6) & 0x1ff | 0x7e00;
  }
  return (float2)(uVar13 | SUB162((undefined1  [16])param_1 >> 0x70,0) & 0x8000);
}

