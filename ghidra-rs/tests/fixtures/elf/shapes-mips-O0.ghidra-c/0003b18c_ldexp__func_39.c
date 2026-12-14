
void ldexp__func_39(f128 x,i32 n)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint *puVar6;
  uint *puVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint local_58 [20];
  
                    /* Unresolved local var: u128 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
  uVar8 = SUB164((undefined1  [16])x >> 0x40,0);
  puVar7 = SUB164((undefined1  [16])x >> 0x20,0);
  puVar6 = SUB164(x,0);
  local_58[3] = puVar7[3];
  if ((~local_58[3] & 0x7fff0000) != 0) {
    local_58[0xc] = *puVar7;
    local_58[0xe] = puVar7[2];
    local_58[0xd] = puVar7[1];
    bVar1 = (local_58[3] & 0x7fffffff) >> 0x10 < 0x7fff;
    if (local_58[0xe] == 0 && (local_58[3] & 0x7fffffff) == 0x7fff0000) {
      bVar1 = local_58[0xd] == 0 && local_58[0xc] == 0;
    }
    if (bVar1) {
      uVar3 = local_58[3] & 0x80000000;
      uVar12 = local_58[3] << 1 | local_58[0xe] >> 0x1f;
      uVar2 = local_58[0xe] << 1 | local_58[0xd] >> 0x1f;
      iVar5 = LZCOUNT(uVar2) + 0x20;
      if (uVar12 != 0) {
        iVar5 = LZCOUNT(uVar12);
      }
      uVar13 = local_58[0xd] << 1 | local_58[0xc] >> 0x1f;
      iVar14 = LZCOUNT(local_58[0xc] << 1) + 0x20;
      if (uVar13 != 0) {
        iVar14 = LZCOUNT(uVar13);
      }
      iVar14 = iVar14 + 0x40;
      if (uVar2 != 0 || uVar12 != 0) {
        iVar14 = iVar5;
      }
      uVar2 = (local_58[3] & 0x7fffffff) >> 0x10;
      if (uVar2 == 0) {
        uVar2 = 0xf - iVar14;
      }
      if ((int)uVar8 < 0) {
        if ((int)-uVar2 < (int)uVar8) {
          puVar6[2] = local_58[0xe];
          *puVar6 = local_58[0xc];
          puVar6[1] = local_58[0xd];
          puVar6[3] = local_58[3] + uVar8 * 0x10000;
          return;
        }
                    /* Unresolved local var: u128 result@[???]
                       Unresolved local var: u7 shift@[???]
                       Unresolved local var: bool exact_tie@[???] */
        if ((int)uVar8 < (int)(-0x70 - uVar2)) {
          puVar6[3] = uVar3;
          puVar6[2] = 0;
          puVar6[1] = 0;
          *puVar6 = 0;
          return;
        }
        local_58[0x13] = 0;
        local_58[0x12] = 0;
        local_58[0x11] = 0;
        local_58[0x10] = 0;
        iVar5 = 1 - (uVar8 + uVar2);
        if ((int)-uVar8 < iVar5) {
          iVar5 = -uVar8;
        }
        uVar8 = 0x10000;
        if ((int)uVar2 < 1) {
          uVar8 = 0;
        }
        uVar2 = iVar5 - 1;
        local_58[0xf] = uVar8 | local_58[3] & 0xffff;
        uVar13 = uVar2 & 0x1f ^ 0x1f;
        uVar12 = uVar2 >> 3 & 0xc;
        uVar8 = 0x40 - LZCOUNT(~local_58[0xd] & local_58[0xd] - 1);
        if (local_58[0xc] != 0) {
          uVar8 = 0x20 - LZCOUNT(~local_58[0xc] & local_58[0xc] - 1);
        }
        uVar10 = *(uint *)((int)local_58 + uVar12 + 0x34);
        uVar15 = *(uint *)((int)local_58 + uVar12 + 0x3c);
        uVar11 = *(uint *)((int)local_58 + uVar12 + 0x38);
        iVar5 = 0x40 - LZCOUNT(~local_58[3] & local_58[3] - 1);
        if (local_58[0xe] != 0) {
          iVar5 = 0x20 - LZCOUNT(~local_58[0xe] & local_58[0xe] - 1);
        }
        uVar4 = iVar5 + 0x40;
        if (local_58[0xc] != 0 || local_58[0xd] != 0) {
          uVar4 = uVar8;
        }
        uVar9 = (*(uint *)((int)local_58 + uVar12 + 0x30) >> (uVar2 & 0x1f) |
                (uVar10 << 1) << uVar13) + 1;
        uVar10 = (uVar10 >> (uVar2 & 0x1f) | (uVar11 << 1) << uVar13) + (uint)(uVar9 == 0);
        uVar8 = uVar11 >> (uVar2 & 0x1f) | (uVar15 << 1) << uVar13;
        uVar12 = uVar8 + (uVar9 == 0 && uVar10 == 0);
        uVar8 = (uVar15 >> (uVar2 & 0x1f)) + (uint)(uVar12 < uVar8);
        puVar6[1] = uVar10 >> 1 | uVar12 * -0x80000000;
        *puVar6 = (uVar9 >> 1 | uVar10 * -0x80000000) & ~(uint)(uVar4 == (uVar2 & 0x7f));
        puVar6[3] = uVar8 >> 1 | uVar3;
        puVar6[2] = uVar12 >> 1 | uVar8 * -0x80000000;
        return;
      }
      if ((int)(0x7ffe - uVar2) < (int)uVar8) {
        puVar6[2] = 0;
        puVar6[3] = uVar3 | 0x7fff0000;
        puVar6[1] = 0;
        *puVar6 = 0;
        return;
      }
      if ((int)(uVar2 + uVar8) < 1) {
        local_58[2] = local_58[0xe];
        local_58[0] = local_58[0xc];
        local_58[1] = local_58[0xd];
        uVar10 = uVar8 & 0x1f ^ 0x1f;
        iVar5 = -(uVar8 >> 3 & 0xc);
        uVar13 = *(uint *)((int)local_58 + iVar5);
        uVar2 = *(uint *)((int)local_58 + iVar5 + 4);
        uVar12 = *(uint *)((int)local_58 + iVar5 + 8);
        iVar5 = *(int *)((int)local_58 + iVar5 + 0xc);
        *puVar6 = uVar13 << (uVar8 & 0x1f);
        puVar6[2] = uVar12 << (uVar8 & 0x1f) | (uVar2 >> 1) >> uVar10;
        puVar6[1] = uVar2 << (uVar8 & 0x1f) | (uVar13 >> 1) >> uVar10;
        puVar6[3] = iVar5 << (uVar8 & 0x1f) | (uVar12 >> 1) >> uVar10 | uVar3;
        return;
      }
      if ((int)uVar2 < 1) {
        local_58[10] = local_58[0xe];
        local_58[8] = local_58[0xc];
        local_58[9] = local_58[0xd];
        local_58[0xb] = local_58[3];
        local_58[7] = 0;
        local_58[6] = 0;
        local_58[5] = 0;
        local_58[4] = 0;
        uVar12 = 1 - uVar2;
        uVar10 = uVar12 & 0x1f ^ 0x1f;
        iVar5 = -(uVar12 >> 3 & 0xc);
        uVar11 = *(uint *)((int)local_58 + iVar5 + 0x20);
        uVar13 = *(uint *)((int)local_58 + iVar5 + 0x24);
        uVar15 = *(uint *)((int)local_58 + iVar5 + 0x28);
        iVar5 = *(int *)((int)local_58 + iVar5 + 0x2c);
        *puVar6 = uVar11 << (uVar12 & 0x1f);
        puVar6[2] = uVar15 << (uVar12 & 0x1f) | (uVar13 >> 1) >> uVar10;
        puVar6[1] = uVar13 << (uVar12 & 0x1f) | (uVar11 >> 1) >> uVar10;
        puVar6[3] = (iVar5 << (uVar12 & 0x1f) | (uVar15 >> 1) >> uVar10) & 0xffff |
                    (uVar2 + uVar8) * 0x10000 | uVar3;
        return;
      }
      puVar6[2] = local_58[0xe];
      *puVar6 = local_58[0xc];
      puVar6[1] = local_58[0xd];
      puVar6[3] = local_58[3] + uVar8 * 0x10000;
      return;
    }
  }
  puVar6[3] = puVar7[3];
  puVar6[2] = puVar7[2];
  puVar6[1] = puVar7[1];
  *puVar6 = *puVar7;
  return;
}

