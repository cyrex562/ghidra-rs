
/* WARNING: Removing unreachable block (ram,0x00044bc4) */

i32 __atomic_compare_exchange_2(u16 *ptr,u16 *expected,u16 desired)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  bool bVar4;
  undefined6 in_register_00000028;
  uint *puVar5;
  char in_RESERVE;
  
  puVar5 = (uint *)(ZEXT48(ptr) & 0xfffffffc);
  uVar1 = *puVar5;
  iVar2 = ((uint)ptr & 3 ^ 2) << 3;
  if ((uVar1 >> iVar2 & 0xffff) == (uint)*expected) {
    sync(0);
    if (in_RESERVE != '\0') {
      uVar3 = storeWordConditionalIndexed
                        ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xffff << iVar2) |
                         (ulonglong)(uint)((int)CONCAT62(in_register_00000028,desired) << iVar2),0,
                         ZEXT48(ptr) & 0xfffffffc);
      *puVar5 = uVar3;
    }
    sync(1);
    bVar4 = true;
  }
  else {
    bVar4 = false;
    sync(1);
  }
  if (!bVar4) {
                    /* Unresolved local var: u16 old_value@[DW_OP_breg3(r3): 0; DW_OP_stack_value]
                        */
    *expected = (u16)(uVar1 >> iVar2);
  }
  return (i32)bVar4;
}

