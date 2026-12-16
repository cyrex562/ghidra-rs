
____0_i32 wcsdup(i32 *str)

{
  uint *puVar1;
  int *piVar2;
  uint *puVar3;
  u8 *puVar4;
  ____u8 puVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
                    /* Unresolved local var: usize size@[???]
                       Unresolved local var: anyopaque * d_opaque@[???]
                       Unresolved local var: i32 * d@[???] */
  uVar7 = 0;
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  piVar2 = str + -1;
  do {
    piVar2 = piVar2 + 1;
    uVar7 = uVar7 + 1;
  } while (*piVar2 != 0);
  uVar6 = (uVar7 & 0x3fffffff) << 2;
                    /* Unresolved local var: u32 size@[???]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
  puVar1 = (uint *)alloc((int)uVar6 + 8,8);
  if (puVar1 == (uint *)0x0) {
    piVar2 = __errno_location();
    *piVar2 = 0xc;
    puVar3 = (uint *)0x0;
  }
  else {
                    /* Unresolved local var: c.malloc.Header * header@[DW_OP_reg3(r3)] */
    *puVar1 = (uint)((uVar7 & 0xffffffff) >> 0x19) & 0x1f;
    puVar1[1] = (uint)((uVar7 & 0xffffffff) << 7) | 3;
    if (uVar6 < 2) {
      uVar6 = 1;
    }
    puVar3 = puVar1 + 2;
    puVar4 = (u8 *)((int)str + -1);
    puVar5 = (____u8)((int)puVar1 + 7);
    do {
      puVar4 = puVar4 + 1;
      puVar5 = puVar5 + 1;
      *puVar5 = *puVar4;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
  }
  return (____0_i32)puVar3;
}

