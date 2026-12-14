
u8 __atomic_fetch_umin_1(u8 *ptr,u8 val)

{
  int iVar1;
  undefined3 in_register_00000015;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  SYNC(0);
  iVar1 = ((uint)ptr & 3) << 3;
  uVar2 = CONCAT31(in_register_00000015,val) << iVar1;
  uVar3 = *(uint *)((uint)ptr & 0xfffffffc);
  uVar4 = (int)uVar3 >> iVar1;
  uVar5 = (uVar4 & 0xff) << iVar1;
  if (uVar2 <= uVar5) {
    uVar5 = uVar2;
  }
  *(uint *)((uint)ptr & 0xfffffffc) = uVar3 & ~(0xff << iVar1) | uVar5 & 0xff << iVar1;
  SYNC(0);
  return (u8)uVar4;
}

