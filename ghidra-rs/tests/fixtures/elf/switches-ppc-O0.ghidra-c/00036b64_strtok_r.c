
____0_c_char strtok_r(____0_c_char maybe_str,c_char *values,____0_c_char *state)

{
  int iVar1;
  ____0_c_char pcVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  c_char *pcVar6;
  ulonglong uVar7;
  
                    /* Unresolved local var: c_char * str@[???]
                       Unresolved local var: usize tok_start@[???] */
  if ((maybe_str != (____0_c_char)0x0) || (maybe_str = *state, maybe_str != (____0_c_char)0x0)) {
                    /* Unresolved local var: u8 sentinel@[???]
                       Unresolved local var: usize i@[???] */
    pcVar2 = maybe_str + -1;
    uVar5 = 0;
    do {
      uVar3 = uVar5;
      pcVar2 = pcVar2 + 1;
      uVar5 = uVar3 + 1;
    } while (*pcVar2 != 0);
                    /* Unresolved local var: usize i@[???] */
    pcVar6 = values + -1;
    uVar7 = 0;
    do {
      uVar4 = uVar7;
      pcVar6 = pcVar6 + 1;
      uVar7 = uVar4 + 1;
    } while (*pcVar6 != 0);
    if (uVar3 != 0) {
      if ((uVar4 & 0xffffffff) != 0) {
                    /* Unresolved local var: usize i@[???] */
        uVar5 = 0;
        do {
          uVar7 = uVar4;
          pcVar6 = values + -1;
                    /* Unresolved local var: u8 value@[???] */
          while (pcVar6 = pcVar6 + 1, maybe_str[uVar5] != *pcVar6) {
            uVar7 = uVar7 - 1;
            if (uVar7 == 0) {
              if (uVar3 <= uVar5) goto LAB_00036c70;
                    /* Unresolved local var: usize i@[???] */
              iVar1 = 0;
              goto LAB_00036c2c;
            }
          }
          uVar5 = uVar5 + 1;
          if (uVar5 == uVar3) {
            return (____0_c_char)0x0;
          }
        } while( true );
      }
      uVar5 = 0;
      goto LAB_00036c70;
    }
  }
  return (____0_c_char)0x0;
LAB_00036c2c:
  do {
    uVar7 = uVar4;
    pcVar6 = values + -1;
    do {
      pcVar6 = pcVar6 + 1;
                    /* Unresolved local var: u8 value@[???] */
      if (maybe_str[iVar1 + uVar5] == *pcVar6) {
                    /* Unresolved local var: usize tok_end@[DW_OP_reg4(r4)] */
        maybe_str[iVar1 + uVar5] = 0;
        uVar3 = iVar1 + uVar5 + 1;
        goto LAB_00036c70;
      }
      uVar7 = uVar7 - 1;
    } while (uVar7 != 0);
    iVar1 = iVar1 + 1;
  } while (iVar1 != uVar3 - uVar5);
LAB_00036c70:
  *state = maybe_str + uVar3;
  return maybe_str + uVar5;
}

