
____0_c_char strdup(c_char *str)

{
  ____u8 puVar1;
  c_char *pcVar2;
  int *piVar3;
  ____u8 puVar4;
  c_char *pcVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
                    /* Unresolved local var: usize len@[???]
                       Unresolved local var: anyopaque * d_opaque@[???]
                       Unresolved local var: c_char * d@[???] */
                    /* Unresolved local var: c_char sentinel@[???]
                       Unresolved local var: usize i@[???] */
  pcVar5 = str + -1;
  uVar7 = 0;
  do {
    uVar6 = uVar7;
    pcVar5 = pcVar5 + 1;
    uVar7 = uVar6 + 1;
  } while (*pcVar5 != 0);
                    /* Unresolved local var: u32 size@[DW_OP_reg29(r29)]
                       Unresolved local var: u8 * ptr@[???]
                       Unresolved local var: u8 * base@[???] */
  puVar1 = alloc((int)uVar6 + 9,8);
  if (puVar1 == (____u8)0x0) {
    piVar3 = __errno_location();
    *piVar3 = 0xc;
    puVar4 = (____u8)0x0;
  }
  else {
                    /* Unresolved local var: c.malloc.Header * header@[DW_OP_reg3(r3)] */
    uVar6 = uVar6 + 1;
    *(int *)puVar1 = (int)((uVar7 & 0xffffffff) >> 0x1b);
    *(uint *)(puVar1 + 4) = (uint)((uVar7 & 0xffffffff) << 5) | 3;
    if ((uVar6 & 0xffffffff) < 2) {
      uVar6 = 1;
    }
    puVar4 = puVar1 + 8;
    pcVar5 = str + -1;
    pcVar2 = puVar1 + 7;
    do {
      pcVar5 = pcVar5 + 1;
      pcVar2 = pcVar2 + 1;
      *pcVar2 = *pcVar5;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
  }
  return puVar4;
}

