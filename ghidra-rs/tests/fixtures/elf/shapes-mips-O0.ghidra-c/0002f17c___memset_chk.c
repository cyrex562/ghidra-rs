
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

____u8 __memset_chk(____u8 dest,c_int c,usize n,usize dest_n)

{
  bool bVar1;
  undefined4 uVar2;
  uint uVar3;
  ____u8 puVar4;
  undefined4 *puVar5;
  u8 uVar6;
  uint *puVar7;
  uint *puVar8;
  int iVar9;
  
  if (n <= dest_n) {
                    /* Unresolved local var: u8 b@[???]
                       Unresolved local var: u8 * d@[???] */
    if (8 < n) {
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: usize begin_aligned@[???]
                       Unresolved local var: u32 splatted@[???] */
      uVar3 = c << 0x18 | (c & 0xffU) << 0x10 | c & 0xffU | (c & 0xffU) << 8;
      *(uint *)dest = uVar3;
      puVar7 = (uint *)(((uint)dest & 0xfffffffc) + 4);
      puVar8 = (uint *)((int)puVar7 +
                       ((uint)(dest + (n - ((uint)dest & 0xfffffffc)) + -5) & 0xfffffffc));
      do {
                    /* Unresolved local var: u32 splatted@[DW_OP_reg2(v0)] */
        *puVar7 = uVar3;
        puVar7 = puVar7 + 1;
      } while (puVar7 != puVar8);
                    /* Unresolved local var: u32 splatted@[DW_OP_reg2(v0)] */
      *(uint *)(dest + (n - 4)) = uVar3;
      return dest;
    }
    if (n != 0) {
      uVar6 = (u8)c;
      if (2 < n) {
        if (n < 5) {
                    /* Unresolved local var: u16 splatted@[DW_OP_reg5(a1)] */
          *dest = uVar6;
          dest[1] = uVar6;
                    /* Unresolved local var: u16 splatted@[DW_OP_reg5(a1)] */
          dest[n - 1] = uVar6;
          dest[n - 2] = uVar6;
          return dest;
        }
                    /* Unresolved local var: u32 splatted@[???] */
        uVar3 = c << 0x18 | (c & 0xffU) << 0x10 | c & 0xffU | (c & 0xffU) << 8;
        *(uint *)dest = uVar3;
                    /* Unresolved local var: u32 splatted@[DW_OP_reg1(at)] */
        *(uint *)(dest + (n - 4)) = uVar3;
        return dest;
      }
                    /* Unresolved local var: u8 splatted@[DW_OP_breg5(a1): 0; DW_OP_stack_value] */
      *dest = uVar6;
                    /* Unresolved local var: u8 splatted@[DW_OP_breg5(a1): 0; DW_OP_stack_value] */
      dest[n - 1] = uVar6;
    }
    return dest;
  }
  trap(0);
  puVar4 = (____u8)0xa3a60;
  if (n <= dest_n) {
    memmoveFast(dest,(____u8)c,n);
    return dest;
  }
  trap(0);
  if (n <= dest_n) {
    if (n < 0x10) {
      if (3 < n) {
        *(undefined4 *)dest = *(undefined4 *)c;
        iVar9 = n - 4;
        uVar3 = n >> 1 & 4;
        *(undefined4 *)(dest + uVar3) = *(undefined4 *)(c + uVar3);
        *(undefined4 *)(dest + (iVar9 - uVar3)) = *(undefined4 *)(c + (iVar9 - uVar3));
        *(undefined4 *)(dest + iVar9) = *(undefined4 *)(c + iVar9);
        return dest;
      }
      if (n != 0) {
        *dest = *(u8 *)c;
        dest[n >> 1] = *(u8 *)(c + (n >> 1));
        dest[n - 1] = *(u8 *)(c + (n - 1));
        return dest;
      }
    }
    else {
      iVar9 = 4 - (c & 3U);
      puVar5 = (undefined4 *)(c + iVar9);
      puVar4 = dest + iVar9;
      *(undefined4 *)dest = *(undefined4 *)c;
      do {
        uVar2 = *puVar5;
        puVar5 = puVar5 + 1;
        *(undefined4 *)puVar4 = uVar2;
        puVar4 = puVar4 + 4;
      } while (puVar5 != (undefined4 *)(((n - iVar9 & 0xfffffffc) - (c & 3U)) + c + 4));
      *(undefined4 *)(dest + (n - 4)) = *(undefined4 *)(c + (n - 4));
    }
    return dest;
  }
  trap(0);
  if (dest_n != 0) {
    puVar4 = dest;
    do {
      if (*puVar4 == 0) goto LAB_0002f49c;
      dest_n = dest_n - 1;
      puVar4 = puVar4 + 1;
    } while (dest_n != 0);
  }
  trap(0);
LAB_0002f49c:
  if (n != 0) {
    uVar3 = 0;
    do {
      if (*(u8 *)(c + uVar3) == 0) goto LAB_0002f4f0;
      puVar4[uVar3] = *(u8 *)(c + uVar3);
      bVar1 = dest_n - 1 != uVar3;
      uVar3 = uVar3 + 1;
    } while ((bVar1) && (uVar3 < n));
    if (dest_n != uVar3) goto LAB_0002f4f0;
    trap(0);
  }
  uVar3 = 0;
LAB_0002f4f0:
  puVar4[uVar3] = 0;
  return dest;
}

