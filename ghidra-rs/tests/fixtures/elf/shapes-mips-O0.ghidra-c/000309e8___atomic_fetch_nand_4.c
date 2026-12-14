
u32 __atomic_fetch_nand_4(u32 *ptr,u32 val)

{
  uint uVar1;
  
  SYNC(0);
  uVar1 = *ptr;
  *ptr = ~(uVar1 & val);
  SYNC(0);
  return uVar1;
}

