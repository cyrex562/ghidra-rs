
____0_i32 wcstok(____0_i32 maybe_str,i32 *values,____0_i32 *state)

{
  int *piVar1;
  ulonglong uVar2;
  int iVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  int *piVar7;
  longlong lVar8;
  
                    /* Unresolved local var: i32 * str@[???]
                       Unresolved local var: usize tok_start@[???] */
  if ((maybe_str != (____0_i32)0x0) || (maybe_str = *state, maybe_str != (____0_i32)0x0)) {
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
    piVar7 = maybe_str + -1;
    uVar4 = 0xffffffffffffffff;
    do {
      piVar7 = piVar7 + 1;
      uVar4 = uVar4 + 1;
    } while (*piVar7 != 0);
                    /* Unresolved local var: usize i@[???] */
    piVar7 = values + -1;
    iVar3 = -1;
    lVar8 = 0;
    do {
      lVar6 = lVar8;
      piVar7 = piVar7 + 1;
      iVar3 = iVar3 + 1;
      lVar8 = lVar6 + 1;
    } while (*piVar7 != 0);
    if ((uVar4 & 0xffffffff) != 0) {
      if (iVar3 != 0) {
                    /* Unresolved local var: i32 c@[???]
                       Unresolved local var: usize i@[???] */
        uVar5 = 0;
        do {
          piVar1 = (int *)((int)maybe_str + (int)((uVar5 & 0xffffffff) << 2));
          lVar8 = lVar6;
          piVar7 = values + -1;
                    /* Unresolved local var: i32 value@[???] */
          while (piVar7 = piVar7 + 1, *piVar1 != *piVar7) {
            lVar8 = lVar8 + -1;
            if (lVar8 == 0) {
              if ((uVar4 & 0xffffffff) <= (uVar5 & 0xffffffff)) goto LAB_00035cfc;
                    /* Unresolved local var: i32 c@[???]
                       Unresolved local var: usize i@[???] */
              uVar2 = 0;
              goto LAB_00035cb0;
            }
          }
          uVar5 = uVar5 + 1;
          if ((uVar5 & 0xffffffff) == (uVar4 & 0xffffffff)) {
            return (____0_i32)0x0;
          }
        } while( true );
      }
      uVar5 = 0;
      goto LAB_00035cfc;
    }
  }
  return (____0_i32)0x0;
LAB_00035cb0:
  do {
    lVar8 = lVar6;
    piVar7 = values + -1;
    do {
      piVar7 = piVar7 + 1;
                    /* Unresolved local var: i32 value@[???] */
      if (*(int *)((int)piVar1 + (int)((uVar2 & 0xffffffff) << 2)) == *piVar7) {
                    /* Unresolved local var: usize tok_end@[DW_OP_reg4(r4)] */
        *(undefined4 *)((int)maybe_str + (int)((uVar2 + uVar5 & 0xffffffff) << 2)) = 0;
        uVar4 = uVar2 + uVar5 + 1;
        goto LAB_00035cfc;
      }
      lVar8 = lVar8 + -1;
    } while (lVar8 != 0);
    uVar2 = uVar2 + 1;
  } while ((uVar2 & 0xffffffff) != (uVar4 - uVar5 & 0xffffffff));
LAB_00035cfc:
  *state = (____0_i32)((int)maybe_str + (int)((uVar4 & 0xffffffff) << 2));
  return (____0_i32)((int)maybe_str + (int)((uVar5 & 0xffffffff) << 2));
}

