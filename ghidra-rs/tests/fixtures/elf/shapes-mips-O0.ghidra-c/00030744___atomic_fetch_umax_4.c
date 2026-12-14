
u32 __atomic_fetch_umax_4(u32 *ptr,u32 val)

{
  uint uVar1;
  uint uVar2;
  
  SYNC(0);
  uVar2 = *ptr;
  uVar1 = uVar2;
  if (uVar2 < val) {
    uVar1 = val;
  }
  *ptr = uVar1;
  SYNC(0);
  return uVar2;
}

