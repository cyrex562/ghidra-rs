
u32 __atomic_exchange_4(u32 *ptr,u32 val)

{
  u32 uVar1;
  
  SYNC(0);
  uVar1 = *ptr;
  *ptr = val;
  SYNC(0);
  return uVar1;
}

