
i32 __atomic_compare_exchange_4(u32 *ptr,u32 *expected,u32 desired)

{
  u32 uVar1;
  u32 uVar2;
  
  uVar1 = *expected;
  SYNC(0);
  uVar2 = *ptr;
  if (uVar2 == uVar1) {
    *ptr = desired;
  }
  SYNC(0);
  if (uVar2 != uVar1) {
                    /* Unresolved local var: u32 old_value@[DW_OP_reg3(v1)] */
    *expected = uVar2;
  }
  return (uint)(uVar2 == uVar1);
}

