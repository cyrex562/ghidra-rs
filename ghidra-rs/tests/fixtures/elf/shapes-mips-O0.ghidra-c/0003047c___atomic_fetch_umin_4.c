
u32 __atomic_fetch_umin_4(u32 *ptr,u32 val)

{
  uint uVar1;
  uint uVar2;
  
  SYNC(0);
  uVar2 = *ptr;
  uVar1 = uVar2;
  if (val <= uVar2) {
    uVar1 = val;
  }
  *ptr = uVar1;
  SYNC(0);
  return uVar2;
}

