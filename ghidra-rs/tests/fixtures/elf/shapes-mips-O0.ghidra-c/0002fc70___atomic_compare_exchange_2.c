
i32 __atomic_compare_exchange_2(u16 *ptr,u16 *expected,u16 desired)

{
  ushort uVar1;
  ushort uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  
  uVar1 = *expected;
  SYNC(0);
  iVar3 = ((uint)ptr & 3) << 3;
  uVar4 = *(uint *)((uint)ptr & 0xfffffffc);
  uVar5 = uVar4 & 0xffff << iVar3;
  if (uVar5 == (uint)uVar1 << iVar3) {
    *(uint *)((uint)ptr & 0xfffffffc) = uVar4 & ~(0xffff << iVar3) | (uint)desired << iVar3;
  }
  uVar2 = (ushort)(uVar5 >> iVar3);
  SYNC(0);
  if (uVar2 != uVar1) {
    *expected = uVar2;
  }
  return (uint)(uVar2 == uVar1);
}

