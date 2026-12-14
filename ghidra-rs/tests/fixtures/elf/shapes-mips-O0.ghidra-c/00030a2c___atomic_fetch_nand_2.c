
u16 __atomic_fetch_nand_2(u16 *ptr,u16 val)

{
  int iVar1;
  uint uVar2;
  undefined2 in_register_00000016;
  uint uVar3;
  
  SYNC(0);
  iVar1 = ((uint)ptr & 3) << 3;
  uVar2 = 0xffff << iVar1;
  uVar3 = *(uint *)((uint)ptr & 0xfffffffc);
  *(uint *)((uint)ptr & 0xfffffffc) =
       uVar3 & ~uVar2 | ~(uVar3 & CONCAT22(in_register_00000016,val) << iVar1) & uVar2;
  SYNC(0);
  return (u16)((uVar3 & uVar2) >> iVar1);
}

