
void ldexp__func_42(f80 x,i32 n)

{
  ushort uVar1;
  bool bVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  ushort uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint *puVar10;
  uint *puVar11;
  uint uVar12;
  uint uVar13;
  ushort uVar14;
  uint uVar15;
  uint uVar16;
  uint local_58 [20];
  
                    /* Unresolved local var: u80 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
  uVar14 = (ushort)((unkuint10)x >> 0x40);
  iVar3 = CONCAT22((short)((uint)register0x00000018 >> 0x10),uVar14);
  puVar11 = (uint *)((unkuint10)x >> 0x20);
  puVar10 = SUB104(x,0);
  uVar1 = (ushort)puVar11[2];
  local_58[2] = (uint)uVar1;
  local_58[0xd] = puVar11[1];
  local_58[0xc] = *puVar11;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: math.F80 b_rep@[???] */
  uVar7 = local_58[2] & 0x7fff;
  if ((uVar7 != 0x7fff) || (local_58[0xc] == 0 && local_58[0xd] == 0x80000000)) {
                    /* Unresolved local var: u80 remove_sign@[???] */
    bVar2 = uVar7 < 0x7fff;
    if (uVar7 == 0x7fff) {
      bVar2 = -1 < (int)local_58[0xd];
    }
    if (bVar2) {
      uVar6 = uVar1 & 0x8000;
      uVar7 = local_58[0xd] << 1 | local_58[0xc] >> 0x1f;
      iVar9 = LZCOUNT(local_58[0xc] << 1) + 0x20;
      if (uVar7 != 0) {
        iVar9 = LZCOUNT(uVar7);
      }
      uVar7 = (local_58[2] & 0x7fff) << 1 | local_58[0xd] >> 0x1f;
      iVar9 = iVar9 + 0x40;
      if (uVar7 != 0) {
        iVar9 = LZCOUNT(uVar7) + 0x20;
      }
      uVar7 = local_58[2] & 0x7fff;
      if ((uVar1 & 0x7fff) == 0) {
        uVar7 = 0x40 - iVar9;
      }
      if (register0x00000018 < 0) {
        if ((int)-uVar7 < iVar3) {
          *puVar10 = local_58[0xc];
          puVar10[1] = local_58[0xd];
          *(ushort *)(puVar10 + 2) = uVar1 + uVar14;
          return;
        }
                    /* Unresolved local var: u7 shift@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: bool exact_tie@[???] */
        if (iVar3 < (int)(-0x40 - uVar7)) {
          *(ushort *)(puVar10 + 2) = uVar6;
          puVar10[1] = 0;
          *puVar10 = 0;
          return;
        }
        local_58[0x13] = 0;
        local_58[0x12] = 0;
        local_58[0x11] = 0;
        local_58[0x10] = 0;
        local_58[0xf] = 0;
        local_58[0xe] = 0;
        *(ushort *)(puVar10 + 2) = uVar6;
        iVar9 = 1 - (iVar3 + uVar7);
        if (-iVar3 < iVar9) {
          iVar9 = -iVar3;
        }
        iVar4 = LZCOUNT(~(local_58[2] | 0x10000) & local_58[2] + 0xffff);
        uVar7 = iVar9 - 1;
        uVar5 = uVar7 >> 3 & 0xc;
        iVar3 = 0x40 - LZCOUNT(iVar4);
        if ((local_58[2] | 0x10000) != 0) {
          iVar3 = 0x20 - iVar4;
        }
        uVar13 = 0x40 - LZCOUNT(~local_58[0xd] & local_58[0xd] - 1);
        if (local_58[0xc] != 0) {
          uVar13 = 0x20 - LZCOUNT(~local_58[0xc] & local_58[0xc] - 1);
        }
        uVar8 = *(uint *)((int)local_58 + uVar5 + 0x34);
        uVar16 = *(uint *)((int)local_58 + uVar5 + 0x38);
        uVar15 = uVar7 & 0x1f ^ 0x1f;
        uVar12 = iVar3 + 0x40;
        if (local_58[0xc] != 0 || local_58[0xd] != 0) {
          uVar12 = uVar13;
        }
        uVar5 = (*(uint *)((int)local_58 + uVar5 + 0x30) >> (uVar7 & 0x1f) | (uVar8 << 1) << uVar15)
                + 1;
        uVar13 = (uVar8 >> (uVar7 & 0x1f) | (uVar16 << 1) << uVar15) + (uint)(uVar5 == 0);
        *puVar10 = (uVar5 >> 1 | uVar13 * -0x80000000) & ~(uint)((uVar7 & 0x7f) == (uVar12 & 0x7f));
        puVar10[1] = uVar13 >> 1 |
                     ((uVar16 >> (uVar7 & 0x1f)) + (uint)(uVar5 == 0 && uVar13 == 0)) * -0x80000000;
        return;
      }
      if ((int)(0x7ffe - uVar7) < iVar3) {
        puVar10[1] = 0x80000000;
        *(ushort *)(puVar10 + 2) = uVar1 | 0x7fff;
        *puVar10 = 0;
        return;
      }
      if ((int)(uVar7 + iVar3) < 1) {
        local_58[1] = local_58[0xd];
        local_58[0] = local_58[0xc];
        uVar13 = uVar14 & 0x1f ^ 0x1f;
        iVar3 = -((uVar14 & 0x60) >> 3);
        uVar7 = *(uint *)((int)local_58 + iVar3);
        uVar5 = *(uint *)((int)local_58 + iVar3 + 4);
        iVar3 = *(int *)((int)local_58 + iVar3 + 8);
        *puVar10 = uVar7 << (uVar14 & 0x1f);
        puVar10[1] = uVar5 << (uVar14 & 0x1f) | (uVar7 >> 1) >> uVar13;
        *(ushort *)(puVar10 + 2) =
             (ushort)(iVar3 << (uVar14 & 0x1f)) | (ushort)((uVar5 >> 1) >> uVar13) | uVar6;
        return;
      }
      if ((int)uVar7 < 1) {
                    /* Unresolved local var: u80 result@[???] */
        local_58[9] = local_58[0xd];
        local_58[8] = local_58[0xc];
        local_58[7] = 0;
        local_58[6] = 0;
        local_58[5] = 0;
        local_58[4] = 0;
        uVar5 = 1 - uVar7;
        iVar9 = -(uVar5 >> 3 & 0xc);
        uVar13 = *(uint *)((int)local_58 + iVar9 + 0x20);
        iVar9 = *(int *)((int)local_58 + iVar9 + 0x24);
        *(ushort *)(puVar10 + 2) = (ushort)(uVar7 + iVar3) | uVar6;
        *puVar10 = uVar13 << (uVar5 & 0x1f);
        puVar10[1] = iVar9 << (uVar5 & 0x1f) | (uVar13 >> 1) >> (uVar5 & 0x1f ^ 0x1f);
        return;
      }
      *puVar10 = local_58[0xc];
      puVar10[1] = local_58[0xd];
      *(ushort *)(puVar10 + 2) = uVar1 + uVar14;
      return;
    }
  }
  puVar10[3] = puVar11[3];
  puVar10[2] = puVar11[2];
  puVar10[1] = puVar11[1];
  *puVar10 = *puVar11;
  return;
}

