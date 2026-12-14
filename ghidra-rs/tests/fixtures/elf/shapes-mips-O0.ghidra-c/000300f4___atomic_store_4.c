
void __atomic_store_4(u32 *dst,u32 value)

{
  SYNC(0);
  *dst = value;
  SYNC(0);
  return;
}

