
u16 __atomic_fetch_umax_2(u16 *ptr,u16 val)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  undefined6 in_register_00000020;
  uint uVar6;
  char in_RESERVE;
  
  uVar6 = ((uint)ptr & 2) << 3 ^ 0x10;
  uVar2 = (int)CONCAT62(in_register_00000020,val) << uVar6;
  uVar3 = 0xffff << uVar6;
  sync(0);
  do {
    puVar5 = (uint *)(ZEXT48(ptr) & 0xfffffffc);
    uVar1 = *puVar5;
    if (uVar2 < (uVar1 & uVar3)) break;
    if (in_RESERVE != '\0') {
      uVar4 = storeWordConditionalIndexed
                        ((ulonglong)(uVar2 & uVar3) | (ulonglong)uVar1 & ~(ulonglong)uVar3,0,
                         ZEXT48(ptr) & 0xfffffffc);
      *puVar5 = uVar4;
    }
  } while (in_RESERVE == '\0' && (uVar1 & uVar3) != uVar2);
  sync(1);
  return (u16)(uVar1 >> uVar6);
}

