
u8 __atomic_fetch_umin_1(u8 *ptr,u8 val)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined7 in_register_00000020;
  uint *puVar6;
  char in_RESERVE;
  
  uVar5 = ((uint)ptr & 3) << 3 ^ 0x18;
  uVar2 = (int)CONCAT71(in_register_00000020,val) << uVar5;
  uVar3 = 0xff << uVar5;
  sync(0);
  do {
    puVar6 = (uint *)(ZEXT48(ptr) & 0xfffffffc);
    uVar1 = *puVar6;
    if ((uVar1 & uVar3) < uVar2) break;
    if (in_RESERVE != '\0') {
      uVar4 = storeWordConditionalIndexed
                        ((ulonglong)(uVar2 & uVar3) | (ulonglong)uVar1 & ~(ulonglong)uVar3,0,
                         ZEXT48(ptr) & 0xfffffffc);
      *puVar6 = uVar4;
    }
  } while (in_RESERVE == '\0' && (uVar1 & uVar3) != uVar2);
  sync(1);
  return (u8)(uVar1 >> uVar5);
}

