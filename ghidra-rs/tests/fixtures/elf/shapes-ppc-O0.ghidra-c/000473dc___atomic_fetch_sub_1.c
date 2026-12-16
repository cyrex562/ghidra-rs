
u8 __atomic_fetch_sub_1(u8 *ptr,u8 val)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  undefined7 in_register_00000020;
  uint *puVar4;
  char in_RESERVE;
  byte in_cr0;
  
  uVar3 = ((uint)ptr & 3) << 3 ^ 0x18;
  sync(0);
  do {
    puVar4 = (uint *)(ZEXT48(ptr) & 0xfffffffc);
    uVar1 = *puVar4;
    if (in_RESERVE != '\0') {
      uVar2 = storeWordConditionalIndexed
                        ((ulonglong)uVar1 -
                         (ulonglong)(uint)((int)CONCAT71(in_register_00000020,val) << uVar3) &
                         (ulonglong)(uint)(0xff << uVar3) |
                         (ulonglong)uVar1 & ~(ulonglong)(uint)(0xff << uVar3),0,
                         ZEXT48(ptr) & 0xfffffffc);
      *puVar4 = uVar2;
      in_cr0 = 2;
    }
  } while (!(bool)(in_cr0 >> 1 & 1));
  sync(1);
  return (u8)(uVar1 >> uVar3);
}

