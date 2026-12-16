
void __atomic_store_4(u32 *dst,u32 value)

{
  sync(0);
  *dst = value;
  return;
}

