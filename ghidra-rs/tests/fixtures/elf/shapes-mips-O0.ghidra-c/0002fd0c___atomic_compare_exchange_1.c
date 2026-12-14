
i32 __atomic_compare_exchange_1(u8 *ptr,u8 *expected,u8 desired)

{
  byte bVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  
  bVar1 = *expected;
  SYNC(0);
  iVar3 = ((uint)ptr & 3) << 3;
  uVar4 = *(uint *)((uint)ptr & 0xfffffffc);
  uVar5 = uVar4 & 0xff << iVar3;
  if (uVar5 == (uint)bVar1 << iVar3) {
    *(uint *)((uint)ptr & 0xfffffffc) = uVar4 & ~(0xff << iVar3) | (uint)desired << iVar3;
  }
  bVar2 = (byte)(uVar5 >> iVar3);
  SYNC(0);
  if (bVar2 != bVar1) {
    *expected = bVar2;
  }
  return (uint)(bVar2 == bVar1);
}

