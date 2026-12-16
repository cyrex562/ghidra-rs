
void __atomic_store_1(u8 *dst,u8 value)

{
  sync(0);
  *dst = value;
  return;
}

