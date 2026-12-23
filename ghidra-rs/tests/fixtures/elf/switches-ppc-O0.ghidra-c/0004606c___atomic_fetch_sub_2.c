
u16 __atomic_fetch_sub_2(u16 *ptr,u16 val)

{
  uint uVar1;
  uint uVar2;
  uint *puVar3;
  undefined6 in_register_00000020;
  uint uVar4;
  char in_RESERVE;
  byte in_cr0;
  
  uVar4 = ((uint)ptr & 2) << 3 ^ 0x10;
  sync(0);
  do {
    puVar3 = (uint *)(ZEXT48(ptr) & 0xfffffffc);
    uVar1 = *puVar3;
    if (in_RESERVE != '\0') {
      uVar2 = storeWordConditionalIndexed
                        ((ulonglong)uVar1 -
                         (ulonglong)(uint)((int)CONCAT62(in_register_00000020,val) << uVar4) &
                         (ulonglong)(uint)(0xffff << uVar4) |
                         (ulonglong)uVar1 & ~(ulonglong)(uint)(0xffff << uVar4),0,
                         ZEXT48(ptr) & 0xfffffffc);
      *puVar3 = uVar2;
      in_cr0 = 2;
    }
  } while (!(bool)(in_cr0 >> 1 & 1));
  sync(1);
  return (u16)(uVar1 >> uVar4);
}

