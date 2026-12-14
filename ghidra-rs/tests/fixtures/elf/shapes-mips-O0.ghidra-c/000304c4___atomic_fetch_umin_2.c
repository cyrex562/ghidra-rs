
u16 __atomic_fetch_umin_2(u16 *ptr,u16 val)

{
  int iVar1;
  undefined2 in_register_00000016;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  SYNC(0);
  iVar1 = ((uint)ptr & 3) << 3;
  uVar2 = CONCAT22(in_register_00000016,val) << iVar1;
  uVar3 = *(uint *)((uint)ptr & 0xfffffffc);
  uVar4 = (int)uVar3 >> iVar1;
  uVar5 = (uVar4 & 0xffff) << iVar1;
  if (uVar2 <= uVar5) {
    uVar5 = uVar2;
  }
  *(uint *)((uint)ptr & 0xfffffffc) = uVar3 & ~(0xffff << iVar1) | uVar5 & 0xffff << iVar1;
  SYNC(0);
  return (u16)uVar4;
}

