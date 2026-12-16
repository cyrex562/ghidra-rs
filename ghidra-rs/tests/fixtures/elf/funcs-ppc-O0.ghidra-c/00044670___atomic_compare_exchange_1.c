
/* WARNING: Removing unreachable block (ram,0x000446c4) */

i32 __atomic_compare_exchange_1(u8 *ptr,u8 *expected,u8 desired)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  undefined7 in_register_00000028;
  int iVar4;
  uint *puVar5;
  char in_RESERVE;
  
  puVar5 = (uint *)(ZEXT48(ptr) & 0xfffffffc);
  uVar1 = *puVar5;
  iVar4 = (~(uint)ptr & 3) << 3;
  if ((uVar1 >> iVar4 & 0xff) == (uint)*expected) {
    sync(0);
    if (in_RESERVE != '\0') {
      uVar2 = storeWordConditionalIndexed
                        ((ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << iVar4) |
                         (ulonglong)(uint)((int)CONCAT71(in_register_00000028,desired) << iVar4),0,
                         ZEXT48(ptr) & 0xfffffffc);
      *puVar5 = uVar2;
    }
    sync(1);
    bVar3 = true;
  }
  else {
    bVar3 = false;
    sync(1);
  }
  if (!bVar3) {
                    /* Unresolved local var: u8 old_value@[DW_OP_breg3(r3): 0; DW_OP_stack_value] */
    *expected = (u8)(uVar1 >> iVar4);
  }
  return (i32)bVar3;
}

