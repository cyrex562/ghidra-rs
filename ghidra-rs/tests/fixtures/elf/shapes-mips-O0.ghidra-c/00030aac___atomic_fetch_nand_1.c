
u8 __atomic_fetch_nand_1(u8 *ptr,u8 val)

{
  int iVar1;
  uint uVar2;
  undefined3 in_register_00000015;
  uint uVar3;
  
  SYNC(0);
  iVar1 = ((uint)ptr & 3) << 3;
  uVar2 = 0xff << iVar1;
  uVar3 = *(uint *)((uint)ptr & 0xfffffffc);
  *(uint *)((uint)ptr & 0xfffffffc) =
       uVar3 & ~uVar2 | ~(uVar3 & CONCAT31(in_register_00000015,val) << iVar1) & uVar2;
  SYNC(0);
  return (u8)((uVar3 & uVar2) >> iVar1);
}

