
void breakPatterns__func_70(usize a,usize b,c_stdlib_qsort_r_Context *context)

{
  u8 uVar1;
  uint uVar2;
  u8 *puVar3;
  int iVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  undefined4 in_register_00000018;
  undefined4 in_register_00000020;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  int iVar10;
  longlong lVar11;
  u8 *puVar12;
  ulonglong uVar13;
  u8 *puVar14;
  ulonglong uVar15;
  int iVar16;
  ulonglong uVar17;
  int local_34 [13];
  
                    /* Unresolved local var: usize len@[???]
                       Unresolved local var: u64 rand@[???]
                       Unresolved local var: u64 modulus@[???]
                       Unresolved local var: usize i@[???] */
  uVar7 = CONCAT44(in_register_00000020,b) - CONCAT44(in_register_00000018,a);
  if (7 < (uVar7 & 0xffffffff)) {
    uVar8 = ((uVar7 & 0xffffffff) >> 1 & 0x7ffffffe) + CONCAT44(in_register_00000018,a);
    uVar9 = uVar8 - 1;
    if ((uVar9 & 0xffffffff) <= (uVar8 + 1 & 0xffffffff)) {
      uVar2 = context->size;
                    /* Unresolved local var: u65 overflowBit@[???]
                       Unresolved local var: u65 x@[???] */
      lVar11 = (ulonglong)(uVar7 != 0) - 1;
      if (lVar11 == 0) {
        lVar11 = LZCOUNT((int)uVar7 + -1) + 0x20;
      }
      else {
        lVar11 = LZCOUNT((int)lVar11);
      }
      puVar3 = context->base;
      local_34[4] = 0;
      local_34[3] = 0;
      local_34[2] = 0;
      local_34[1] = 0;
      local_34[0] = 1;
      iVar4 = *(int *)((int)local_34 + ((uint)((0x40U - lVar11 & 0xffffffff) >> 3) & 0xc));
      if ((ulonglong)uVar2 != 0) {
                    /* Unresolved local var: usize other@[???] */
        iVar10 = (int)uVar9;
        uVar15 = 0;
        iVar16 = 0;
        uVar6 = uVar7;
        do {
          uVar5 = (uVar6 & 0x7ffff) << 0xd ^ uVar6;
          uVar15 = ((uVar15 & 0x7ffff) << 0xd | (uVar6 & 0xffffffff) >> 0x13) ^ uVar15;
          uVar5 = ((uVar15 & 0x7f) << 0x19 | (uVar5 & 0xffffffff) >> 7) ^ uVar5;
          uVar6 = (uVar5 & 0x7fff) << 0x11 ^ uVar5;
          uVar13 = uVar6 & (ulonglong)(uint)(iVar4 << ((uint)(0x40U - lVar11) & 0x1f)) - 1;
          uVar17 = 0;
          if ((uVar7 & 0xffffffff) <= (uVar13 & 0xffffffff)) {
            uVar17 = uVar7;
          }
          uVar15 = uVar15 >> 7 ^ uVar15;
          puVar14 = puVar3 + uVar2 * iVar10 + -1 + uVar2 * iVar16;
          uVar15 = ((uVar15 & 0x7fff) << 0x11 | (uVar5 & 0xffffffff) >> 0xf) ^ uVar15;
          puVar12 = puVar3 + ((a + (int)uVar13) - (int)uVar17) * uVar2 + -1;
          uVar17 = (ulonglong)uVar2;
          do {
            puVar12 = puVar12 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
            puVar14 = puVar14 + 1;
            uVar1 = *puVar14;
            *puVar14 = *puVar12;
            *puVar12 = uVar1;
            uVar17 = uVar17 - 1;
          } while (uVar17 != 0);
          uVar17 = uVar9 & 0xffffffff;
          uVar9 = uVar9 + 1;
          iVar16 = iVar16 + 1;
        } while (uVar17 <= (uVar8 & 0xffffffff));
      }
    }
  }
  return;
}

