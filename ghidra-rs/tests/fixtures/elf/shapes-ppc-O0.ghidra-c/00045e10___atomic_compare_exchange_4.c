
/* WARNING: Removing unreachable block (ram,0x00045e38) */

i32 __atomic_compare_exchange_4(u32 *ptr,u32 *expected,u32 desired)

{
  u32 uVar1;
  u32 uVar2;
  bool bVar3;
  undefined4 in_register_00000018;
  undefined4 in_register_00000028;
  char in_RESERVE;
  
  uVar1 = *ptr;
  if (uVar1 == *expected) {
    sync(0);
    if (in_RESERVE != '\0') {
      uVar2 = storeWordConditionalIndexed
                        (CONCAT44(in_register_00000028,desired),0,CONCAT44(in_register_00000018,ptr)
                        );
      *ptr = uVar2;
    }
    sync(1);
    bVar3 = true;
  }
  else {
    bVar3 = false;
    sync(1);
  }
  if (!bVar3) {
                    /* Unresolved local var: u32 old_value@[DW_OP_reg6(r6)] */
    *expected = uVar1;
  }
  return (i32)bVar3;
}

