
void __aeabi_memclr(u8 *dest,usize n)

{
  u8 *puVar1;
  uint uVar2;
  undefined4 *puVar3;
  
                    /* Unresolved local var: u8 * d@[DW_OP_reg0(r0)]
                       Unresolved local var: u8 b@[???] */
  if (0x20 < n) {
                    /* Unresolved local var: usize i@[???]
                       Unresolved local var: usize begin_aligned@[???] */
    dest[0] = 0;
    dest[1] = 0;
    dest[2] = 0;
    dest[3] = 0;
    *(undefined4 *)(dest + 4) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
    *(undefined4 *)(dest + 8) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
    *(undefined4 *)(dest + 0xc) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
    uVar2 = (uint)(dest + (n - (int)((uint)dest & 0xfffffff0)) + -0x11) >> 4;
    puVar3 = (undefined4 *)((uint)dest & 0xfffffff0);
    do {
      puVar3[4] = 0;
      puVar3[5] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
      puVar3[6] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
      puVar3[7] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
      uVar2 = uVar2 - 1;
      puVar3 = puVar3 + 4;
    } while (uVar2 != 0);
    puVar1 = dest + (n - 0x10);
    puVar1[0] = 0;
    puVar1[1] = 0;
    puVar1[2] = 0;
    puVar1[3] = 0;
    *(undefined4 *)(dest + (n - 0xc)) =
         *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
    *(undefined4 *)(dest + (n - 8)) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8)
    ;
    *(undefined4 *)(dest + (n - 4)) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc)
    ;
    return;
  }
  if (n == 0) {
    return;
  }
  if (n < 5) {
    if (n < 3) {
                    /* Unresolved local var: u8 splatted@[???] */
      *dest = 0;
                    /* Unresolved local var: u8 splatted@[???] */
      dest[n - 1] = 0;
      return;
    }
                    /* Unresolved local var: u16 splatted@[???] */
    dest[0] = 0;
    dest[1] = 0;
                    /* Unresolved local var: u16 splatted@[???] */
    (dest + (n - 2))[0] = 0;
    (dest + (n - 2))[1] = 0;
    return;
  }
  if (n < 9) {
                    /* Unresolved local var: u32 splatted@[???] */
    dest[0] = 0;
    dest[1] = 0;
    dest[2] = 0;
    dest[3] = 0;
                    /* Unresolved local var: u32 splatted@[???] */
    puVar1 = dest + (n - 4);
    puVar1[0] = 0;
    puVar1[1] = 0;
    puVar1[2] = 0;
    puVar1[3] = 0;
    return;
  }
  if (n < 0x11) {
    dest[4] = 0;
    dest[5] = 0;
    dest[6] = 0;
    dest[7] = 0;
    dest[0] = 0;
    dest[1] = 0;
    dest[2] = 0;
    dest[3] = 0;
    puVar1 = dest + (n - 4);
    puVar1[0] = 0;
    puVar1[1] = 0;
    puVar1[2] = 0;
    puVar1[3] = 0;
    puVar1 = dest + (n - 8);
    puVar1[0] = 0;
    puVar1[1] = 0;
    puVar1[2] = 0;
    puVar1[3] = 0;
    return;
  }
  dest[0] = 0;
  dest[1] = 0;
  dest[2] = 0;
  dest[3] = 0;
  *(undefined4 *)(dest + 4) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
  *(undefined4 *)(dest + 8) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  *(undefined4 *)(dest + 0xc) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  puVar1 = dest + (n - 0x10);
  puVar1[0] = 0;
  puVar1[1] = 0;
  puVar1[2] = 0;
  puVar1[3] = 0;
  *(undefined4 *)(dest + (n - 0xc)) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4)
  ;
  *(undefined4 *)(dest + (n - 8)) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  *(undefined4 *)(dest + (n - 4)) = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  return;
}

